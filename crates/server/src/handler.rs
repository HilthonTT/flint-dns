//! Turns a request into a response: policy checks, then authoritative data,
//! then (for permitted clients) recursion.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use oakdns_proto::dnssec::Security;
use oakdns_proto::message::{MAX_MESSAGE_LEN, MIN_UDP_PAYLOAD, peek_header};
use oakdns_proto::types::{CLASS_IN, OPCODE_QUERY};
use oakdns_proto::{Edns, Header, Message, Rcode, Record, RecordType, name};
use oakdns_resolver::Resolver;

use crate::acl::Acl;
use crate::authority::ZoneSet;
use crate::ratelimit::{RateLimiter, Verdict, slipped};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

pub struct Handler {
    zones: RwLock<Arc<ZoneSet>>,
    resolver: Option<Arc<Resolver>>,
    recursion_acl: Acl,
    max_udp_payload: u16,
    rate_limiter: Option<RateLimiter>,
}

impl Handler {
    pub fn new(
        zones: ZoneSet,
        resolver: Option<Arc<Resolver>>,
        recursion_acl: Acl,
        max_udp_payload: u16,
    ) -> Handler {
        Handler {
            zones: RwLock::new(Arc::new(zones)),
            resolver,
            recursion_acl,
            max_udp_payload: max_udp_payload.max(MIN_UDP_PAYLOAD),
            rate_limiter: None,
        }
    }

    /// Enables response rate limiting and per-client query quotas.
    pub fn with_rate_limiter(mut self, limiter: RateLimiter) -> Handler {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Atomically swaps in a new set of zones (used for reloads).
    pub fn replace_zones(&self, zones: ZoneSet) {
        *self.zones.write().expect("zones lock") = Arc::new(zones);
    }

    pub fn zones(&self) -> Arc<ZoneSet> {
        self.zones.read().expect("zones lock").clone()
    }

    pub fn resolver(&self) -> Option<&Arc<Resolver>> {
        self.resolver.as_ref()
    }

    fn recursion_allowed(&self, client: IpAddr) -> bool {
        self.resolver.is_some() && self.recursion_acl.allows(client)
    }

    /// Handles one wire-format request. Returns `None` when no reply
    /// should be sent (e.g. the packet was itself a response).
    pub async fn handle(
        &self,
        data: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let req = match Message::from_bytes(data) {
            Ok(req) => req,
            Err(e) => {
                tracing::debug!(%client, error = %e, "unparseable request");
                return formerr_for(data);
            }
        };
        if req.header.response {
            return None;
        }
        if let Some(rl) = &self.rate_limiter
            && !rl.allow_query(client)
        {
            tracing::debug!(%client, "query quota exceeded");
            if transport == Transport::Udp {
                return None;
            }
            let mut refused = Message::response_to(&req);
            refused.set_rcode(Rcode::REFUSED);
            return refused.to_bytes(MAX_MESSAGE_LEN).ok();
        }
        let mut resp = self.respond(&req, client).await;
        if transport == Transport::Udp
            && let Some(rl) = &self.rate_limiter
        {
            match rl.check_response(client, &resp) {
                Verdict::Send => {}
                Verdict::Slip => resp = slipped(&resp),
                Verdict::Drop => {
                    tracing::debug!(%client, "response rate limited");
                    return None;
                }
            }
        }

        let limit = match transport {
            Transport::Tcp => MAX_MESSAGE_LEN,
            Transport::Udp => req
                .edns
                .as_ref()
                .map_or(MIN_UDP_PAYLOAD, |e| e.udp_payload.min(self.max_udp_payload))
                as usize,
        };
        match resp.to_bytes_truncated(limit) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode response");
                let mut fail = Message::response_to(&req);
                fail.set_rcode(Rcode::SERVFAIL);
                fail.to_bytes(limit).ok()
            }
        }
    }

    pub async fn respond(&self, req: &Message, client: IpAddr) -> Message {
        let mut resp = Message::response_to(req);
        resp.header.recursion_available = self.recursion_allowed(client);
        if let Some(edns) = &req.edns {
            resp.edns = Some(Edns::new(self.max_udp_payload, edns.dnssec_ok));
            if edns.version > 0 {
                resp.set_rcode(Rcode::BADVERS);
                return resp;
            }
        }
        if req.header.opcode != OPCODE_QUERY {
            resp.set_rcode(Rcode::NOTIMP);
            return resp;
        }
        let [question] = req.questions.as_slice() else {
            resp.set_rcode(Rcode::FORMERR);
            return resp;
        };
        if question.qclass != CLASS_IN {
            resp.set_rcode(Rcode::REFUSED);
            return resp;
        }
        if matches!(
            question.qtype,
            RecordType::AXFR | RecordType::IXFR | RecordType::OPT
        ) {
            // Zone transfers are not offered.
            resp.set_rcode(Rcode::REFUSED);
            return resp;
        }

        let qname = &question.name;
        let qtype = question.qtype;
        let dnssec_ok = req.dnssec_ok();

        let zones = self.zones();
        if let Some(zone) = zones.find(qname, qtype) {
            let ans = zone.lookup(qname, qtype, dnssec_ok);
            let referral = !ans.authoritative;
            // A referral is useless to a client that wants recursion.
            if !(referral && req.header.recursion_desired && self.recursion_allowed(client)) {
                resp.header.authoritative = ans.authoritative;
                resp.set_rcode(ans.rcode);
                resp.answers = ans.answers;
                resp.authorities = ans.authorities;
                resp.additionals = ans.additionals;
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, rcode = %resp.rcode(), "authoritative");
                return resp;
            }
        }

        if !req.header.recursion_desired || !self.recursion_allowed(client) {
            resp.set_rcode(Rcode::REFUSED);
            return resp;
        }
        let resolver = self
            .resolver
            .as_ref()
            .expect("checked by recursion_allowed");
        match resolver.resolve(qname, qtype).await {
            Ok(answer) => {
                let cd = req.header.checking_disabled;
                if answer.security == Security::Bogus && !cd {
                    tracing::info!(%client, qname = %name::fqdn(qname), %qtype, "bogus answer, SERVFAIL");
                    resp.set_rcode(Rcode::SERVFAIL);
                    return resp;
                }
                resp.set_rcode(answer.rcode);
                resp.header.authentic_data = answer.security == Security::Secure
                    && (dnssec_ok || req.header.authentic_data)
                    && !cd;
                resp.answers = strip_dnssec(answer.answers, dnssec_ok, qtype);
                resp.authorities = strip_dnssec(answer.authorities, dnssec_ok, qtype);
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, rcode = %answer.rcode, security = %answer.security, "recursive");
            }
            Err(e) => {
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, error = %e, "resolution failed");
                resp.set_rcode(Rcode::SERVFAIL);
            }
        }
        resp
    }
}

/// Removes DNSSEC records for clients that didn't ask for them (DO=0),
/// except when the query was for that type.
fn strip_dnssec(records: Vec<Record>, dnssec_ok: bool, qtype: RecordType) -> Vec<Record> {
    if dnssec_ok {
        return records;
    }
    records
        .into_iter()
        .filter(|r| !r.rtype().is_dnssec() || r.rtype() == qtype)
        .collect()
}

/// A FORMERR reply for a request we couldn't parse, if its header is
/// readable and it isn't itself a response.
fn formerr_for(data: &[u8]) -> Option<Vec<u8>> {
    let header = peek_header(data)?;
    if header.response {
        return None;
    }
    let mut resp = Message {
        header: Header {
            id: header.id,
            response: true,
            opcode: header.opcode,
            recursion_desired: header.recursion_desired,
            ..Header::default()
        },
        ..Message::default()
    };
    resp.set_rcode(Rcode::FORMERR);
    resp.to_bytes(MIN_UDP_PAYLOAD as usize).ok()
}
