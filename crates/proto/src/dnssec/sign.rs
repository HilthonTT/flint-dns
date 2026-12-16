//! A small offline zone signer: ECDSA P-256/SHA-256 (algorithm 13) keys,
//! NSEC chains (RFC 4034) and RRSIGs over every authoritative RRset.

use std::collections::{BTreeSet, HashMap};

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use super::crypto;
use super::verify::signed_data;
use crate::error::{Error, Result};
use crate::name;
use crate::rdata::{Dnskey, Ds, RData, Rrsig};
use crate::record::Record;
use crate::types::RecordType;

pub const ALGORITHM: u8 = 13;

/// A DNSSEC signing key held in memory.
pub struct SigningKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    pub dnskey: Dnskey,
}

impl SigningKey {
    /// Generates a new key. `ksk` sets the SEP flag (key-signing key).
    pub fn generate(ksk: bool) -> Result<SigningKey> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| Error::Dnssec("key generation failed".into()))?;
        SigningKey::from_pkcs8(pkcs8.as_ref(), ksk)
    }

    pub fn from_pkcs8(pkcs8: &[u8], ksk: bool) -> Result<SigningKey> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_| Error::Dnssec("invalid PKCS#8 ECDSA P-256 key".into()))?;
        // Uncompressed point: 0x04 || X || Y. DNSKEY carries X || Y.
        let public_key = pair.public_key().as_ref()[1..].to_vec();
        let flags = Dnskey::ZONE_KEY | if ksk { Dnskey::SEP } else { 0 };
        Ok(SigningKey {
            pair,
            pkcs8: pkcs8.to_vec(),
            dnskey: Dnskey {
                flags,
                protocol: 3,
                algorithm: ALGORITHM,
                public_key,
            },
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn key_tag(&self) -> u16 {
        crypto::key_tag(&self.dnskey)
    }

    /// The SHA-256 DS record to publish in the parent zone.
    pub fn ds(&self, owner: &str) -> Ds {
        Ds {
            key_tag: self.key_tag(),
            algorithm: ALGORITHM,
            digest_type: 2,
            digest: crypto::ds_digest(owner, &self.dnskey, 2).expect("SHA-256 is supported"),
        }
    }

    fn sign(
        &self,
        rrset: &[Record],
        signer: &str,
        inception: u32,
        expiration: u32,
    ) -> Result<Record> {
        let owner = &rrset[0].name;
        let labels = name::split(owner).iter().filter(|l| **l != "*").count() as u8;
        let mut sig = Rrsig {
            type_covered: rrset[0].rtype(),
            algorithm: ALGORITHM,
            labels,
            original_ttl: rrset[0].ttl,
            expiration,
            inception,
            key_tag: self.key_tag(),
            signer_name: signer.to_string(),
            signature: Vec::new(),
        };
        let data = signed_data(rrset, &sig)?;
        sig.signature = self
            .pair
            .sign(&SystemRandom::new(), &data)
            .map_err(|_| Error::Dnssec("signing failed".into()))?
            .as_ref()
            .to_vec();
        Ok(Record::new(owner.clone(), rrset[0].ttl, RData::RRSIG(sig)))
    }
}

/// Signs a zone. Existing DNSSEC records (RRSIG, NSEC, NSEC3, DNSKEY) are
/// discarded and regenerated. Returns the signed records.
pub fn sign_zone(
    origin: &str,
    records: Vec<Record>,
    ksk: &SigningKey,
    zsk: &SigningKey,
    inception: u32,
    expiration: u32,
) -> Result<Vec<Record>> {
    let origin = name::normalize(origin)?;
    let mut records: Vec<Record> = records
        .into_iter()
        .filter(|r| {
            !matches!(
                r.rtype(),
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::DNSKEY
            )
        })
        .collect();

    let soa = records
        .iter()
        .find(|r| r.name == origin && r.rtype() == RecordType::SOA)
        .ok_or_else(|| Error::Dnssec("zone has no SOA at the apex".into()))?;
    let RData::SOA(soa_data) = &soa.rdata else {
        unreachable!()
    };
    let neg_ttl = soa.ttl.min(soa_data.minimum);
    let dnskey_ttl = soa.ttl;

    for key in [ksk, zsk] {
        records.push(Record::new(
            origin.clone(),
            dnskey_ttl,
            RData::DNSKEY(key.dnskey.clone()),
        ));
    }

    // Delegation points (non-apex NS owners); names below them are glue.
    let cuts: Vec<String> = records
        .iter()
        .filter(|r| r.rtype() == RecordType::NS && r.name != origin)
        .map(|r| r.name.clone())
        .collect();
    let below_cut = |n: &str| cuts.iter().any(|c| n != c && name::is_subdomain(n, c));

    let mut by_name: HashMap<String, Vec<Record>> = HashMap::new();
    for rec in &records {
        by_name
            .entry(rec.name.clone())
            .or_default()
            .push(rec.clone());
    }

    // NSEC chain over authoritative names and delegation points.
    let mut owners: Vec<String> = by_name.keys().filter(|n| !below_cut(n)).cloned().collect();
    owners.sort_by(|a, b| name::canonical_cmp(a, b));
    for (i, owner) in owners.iter().enumerate() {
        let next = owners[(i + 1) % owners.len()].clone();
        let is_cut = cuts.contains(owner);
        let mut types: BTreeSet<u16> = by_name[owner]
            .iter()
            .map(|r| r.rtype())
            .filter(|t| !is_cut || matches!(t, RecordType::NS | RecordType::DS))
            .map(|t| t.to_u16())
            .collect();
        types.insert(RecordType::NSEC.to_u16());
        types.insert(RecordType::RRSIG.to_u16());
        let nsec = Record::new(
            owner.clone(),
            neg_ttl,
            RData::NSEC {
                next,
                types: types.into_iter().map(RecordType::from).collect(),
            },
        );
        by_name.get_mut(owner).expect("owner exists").push(nsec);
    }

    // Sign every authoritative RRset.
    let mut out = Vec::new();
    for (owner, recs) in &by_name {
        let mut types: Vec<RecordType> = recs.iter().map(|r| r.rtype()).collect();
        types.sort_by_key(|t| t.to_u16());
        types.dedup();
        for rtype in types {
            let rrset: Vec<Record> = recs
                .iter()
                .filter(|r| r.rtype() == rtype)
                .cloned()
                .collect();
            let authoritative = if below_cut(owner) {
                false
            } else if cuts.contains(owner) {
                matches!(rtype, RecordType::DS | RecordType::NSEC)
            } else {
                true
            };
            if authoritative {
                let key = if rtype == RecordType::DNSKEY {
                    ksk
                } else {
                    zsk
                };
                out.push(key.sign(&rrset, &origin, inception, expiration)?);
            }
            out.extend(rrset);
        }
    }
    // Canonical name order; SOA first within the apex for readability.
    let rank = |r: &Record| (r.rtype() != RecordType::SOA, r.rtype().to_u16());
    out.sort_by(|a, b| name::canonical_cmp(&a.name, &b.name).then(rank(a).cmp(&rank(b))));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::{denial, verify};
    use crate::zonefile;

    #[test]
    fn signed_zone_verifies() {
        let zone = "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\nsub NS ns.sub\nns.sub A 192.0.2.3\n";
        let records = zonefile::parse(zone, "example.test", "t").unwrap();
        let ksk = SigningKey::generate(true).unwrap();
        let zsk = SigningKey::generate(false).unwrap();
        let signed = sign_zone("example.test", records, &ksk, &zsk, 1000, 2_000_000_000).unwrap();

        let rrset = |owner: &str, t: RecordType| -> Vec<Record> {
            signed
                .iter()
                .filter(|r| r.name == owner && r.rtype() == t)
                .cloned()
                .collect()
        };
        let sig = |owner: &str, t: RecordType| -> Rrsig {
            verify::signatures_for(&signed, owner, t)[0].clone()
        };

        verify::verify_rrset(
            &rrset("www.example.test", RecordType::A),
            &sig("www.example.test", RecordType::A),
            &zsk.dnskey,
            5000,
        )
        .unwrap();
        verify::verify_rrset(
            &rrset("example.test", RecordType::DNSKEY),
            &sig("example.test", RecordType::DNSKEY),
            &ksk.dnskey,
            5000,
        )
        .unwrap();
        assert!(crypto::ds_matches(
            "example.test",
            &ksk.dnskey,
            &ksk.ds("example.test")
        ));

        // Glue and delegation NS are not signed; the delegation's NSEC is.
        assert!(verify::signatures_for(&signed, "ns.sub.example.test", RecordType::A).is_empty());
        assert!(verify::signatures_for(&signed, "sub.example.test", RecordType::NS).is_empty());
        assert!(denial::proves_no_ds(
            &signed,
            "sub.example.test",
            "example.test"
        ));

        // The NSEC chain proves non-existence.
        let nsecs: Vec<Record> = signed
            .iter()
            .filter(|r| r.rtype() == RecordType::NSEC)
            .cloned()
            .collect();
        assert!(denial::nsec_nxdomain(&nsecs, "nope.example.test"));
        assert!(denial::nsec_nodata(
            &nsecs,
            "www.example.test",
            RecordType::AAAA
        ));
    }
}
