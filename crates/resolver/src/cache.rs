//! In-memory answer cache with TTL decay, negative caching (RFC 2308) and
//! bounded size.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use flintdns_proto::dnssec::Security;
use flintdns_proto::{Rcode, Record, RecordType};

#[derive(Clone, Debug)]
pub struct CacheConfig {
    pub max_entries: usize,
    /// Upper bound for positive answers, in seconds.
    pub max_ttl: u32,
    /// Lower bound, so very short TTLs don't defeat the cache.
    pub min_ttl: u32,
    /// Upper bound for NXDOMAIN/NODATA answers.
    pub max_negative_ttl: u32,
    /// Upper bound for answers that failed DNSSEC validation.
    pub max_bogus_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            max_entries: 100_000,
            max_ttl: 86_400,
            min_ttl: 0,
            max_negative_ttl: 3_600,
            max_bogus_ttl: 60,
        }
    }
}

/// A complete answer to one question, as served to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedAnswer {
    pub rcode: Rcode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub security: Security,
}

struct Entry {
    answer: CachedAnswer,
    stored: Instant,
    ttl: u32,
}

pub struct Cache {
    config: CacheConfig,
    entries: Mutex<HashMap<(String, RecordType), Entry>>,
}

impl Cache {
    pub fn new(config: CacheConfig) -> Cache {
        Cache {
            config,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().expect("cache lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.entries.lock().expect("cache lock").clear();
    }

    /// Looks up an answer; record TTLs are decremented by the time spent in
    /// the cache.
    pub fn get(&self, name: &str, qtype: RecordType) -> Option<CachedAnswer> {
        let mut entries = self.entries.lock().expect("cache lock");
        let key = (name.to_string(), qtype);
        let entry = entries.get(&key)?;
        let elapsed = entry.stored.elapsed().as_secs() as u32;
        if elapsed >= entry.ttl {
            entries.remove(&key);
            return None;
        }
        let remaining = entry.ttl - elapsed;
        let mut answer = entry.answer.clone();
        for rec in answer
            .answers
            .iter_mut()
            .chain(answer.authorities.iter_mut())
        {
            rec.ttl = rec.ttl.saturating_sub(elapsed).min(remaining);
        }
        Some(answer)
    }

    /// Stores an answer. The cache lifetime is derived from the records
    /// (or the SOA for negative answers) and clamped by the configuration.
    pub fn insert(&self, name: &str, qtype: RecordType, answer: CachedAnswer) {
        let Some(ttl) = self.ttl_for(&answer) else {
            return;
        };
        if ttl == 0 {
            return;
        }
        let mut entries = self.entries.lock().expect("cache lock");
        if entries.len() >= self.config.max_entries {
            evict(&mut entries, self.config.max_entries);
        }
        entries.insert(
            (name.to_string(), qtype),
            Entry {
                answer,
                stored: Instant::now(),
                ttl,
            },
        );
    }

    fn ttl_for(&self, answer: &CachedAnswer) -> Option<u32> {
        let positive = !answer.answers.is_empty() && answer.rcode == Rcode::NOERROR;
        let ttl = if positive {
            answer
                .answers
                .iter()
                .map(|r| r.ttl)
                .min()?
                .min(self.config.max_ttl)
        } else if matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
            // RFC 2308: negative TTL is min(SOA TTL, SOA MINIMUM).
            let soa = answer.authorities.iter().find_map(|r| match &r.rdata {
                flintdns_proto::RData::SOA(s) => Some(r.ttl.min(s.minimum)),
                _ => None,
            })?;
            soa.min(self.config.max_negative_ttl)
        } else {
            return None;
        };
        let ttl = ttl.max(self.config.min_ttl);
        Some(if answer.security == Security::Bogus {
            ttl.min(self.config.max_bogus_ttl)
        } else {
            ttl
        })
    }
}

/// Drops expired entries, then the soonest-to-expire tenth of the cache.
fn evict(entries: &mut HashMap<(String, RecordType), Entry>, max: usize) {
    entries.retain(|_, e| e.stored.elapsed() < Duration::from_secs(e.ttl as u64));
    if entries.len() < max {
        return;
    }
    let mut expiries: Vec<(Instant, (String, RecordType))> = entries
        .iter()
        .map(|(k, e)| (e.stored + Duration::from_secs(e.ttl as u64), k.clone()))
        .collect();
    expiries.sort_by_key(|(t, _)| *t);
    for (_, key) in expiries.into_iter().take(max / 10 + 1) {
        entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use flintdns_proto::RData;
    use flintdns_proto::rdata::Soa;

    use super::*;

    fn positive(ttl: u32) -> CachedAnswer {
        CachedAnswer {
            rcode: Rcode::NOERROR,
            answers: vec![Record::new("a.test", ttl, RData::A(Ipv4Addr::LOCALHOST))],
            authorities: vec![],
            security: Security::Insecure,
        }
    }

    #[test]
    fn stores_and_expires() {
        let cache = Cache::new(CacheConfig::default());
        cache.insert("a.test", RecordType::A, positive(300));
        assert!(cache.get("a.test", RecordType::A).is_some());
        assert!(cache.get("a.test", RecordType::AAAA).is_none());

        cache.insert("b.test", RecordType::A, positive(0));
        assert!(
            cache.get("b.test", RecordType::A).is_none(),
            "TTL 0 is not cached"
        );
    }

    #[test]
    fn negative_ttl_uses_soa_minimum() {
        let cache = Cache::new(CacheConfig::default());
        let soa = Record::new(
            "test",
            3600,
            RData::SOA(Soa {
                mname: "ns.test".into(),
                rname: "h.test".into(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 30,
            }),
        );
        let answer = CachedAnswer {
            rcode: Rcode::NXDOMAIN,
            answers: vec![],
            authorities: vec![soa],
            security: Security::Insecure,
        };
        assert_eq!(cache.ttl_for(&answer), Some(30));

        let no_soa = CachedAnswer {
            authorities: vec![],
            ..answer
        };
        assert_eq!(cache.ttl_for(&no_soa), None, "negative answers need an SOA");
    }

    #[test]
    fn bogus_and_max_ttl_are_capped() {
        let cache = Cache::new(CacheConfig::default());
        assert_eq!(cache.ttl_for(&positive(1_000_000)), Some(86_400));
        let bogus = CachedAnswer {
            security: Security::Bogus,
            ..positive(3600)
        };
        assert_eq!(cache.ttl_for(&bogus), Some(60));
    }

    #[test]
    fn evicts_when_full() {
        let cache = Cache::new(CacheConfig {
            max_entries: 10,
            ..CacheConfig::default()
        });
        for i in 0..25 {
            cache.insert(&format!("n{i}.test"), RecordType::A, positive(300 + i));
        }
        assert!(cache.len() <= 10);
        assert!(
            cache.get("n24.test", RecordType::A).is_some(),
            "newest entry kept"
        );
    }
}
