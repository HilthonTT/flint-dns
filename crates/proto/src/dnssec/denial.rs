//! Authenticated denial of existence: NSEC (RFC 4035) and NSEC3 (RFC 5155).
//!
//! These functions check the *logic* of a proof. The caller is responsible
//! for verifying the signatures on the NSEC/NSEC3 records first.

use std::cmp::Ordering;

use data_encoding::BASE32HEX_NOPAD;
use ring::digest;

use crate::name;
use crate::rdata::{Nsec3, RData};
use crate::record::Record;
use crate::types::RecordType;

/// NSEC3 hashes with more iterations than this are not computed
/// (RFC 9276 recommends treating them as unproven).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

fn nsecs(records: &[Record]) -> impl Iterator<Item = (&str, &str, &[RecordType])> {
    records.iter().filter_map(|r| match &r.rdata {
        RData::NSEC { next, types } => Some((r.name.as_str(), next.as_str(), types.as_slice())),
        _ => None,
    })
}

fn nsec3s(records: &[Record]) -> impl Iterator<Item = (&Record, &Nsec3)> {
    records.iter().filter_map(|r| match &r.rdata {
        RData::NSEC3(n) => Some((r, n)),
        _ => None,
    })
}

/// True when the NSEC interval (owner, next) contains `name`.
pub fn nsec_covers(owner: &str, next: &str, name: &str) -> bool {
    let after_owner = name::canonical_cmp(owner, name) == Ordering::Less;
    let before_next = name::canonical_cmp(name, next) == Ordering::Less;
    if name::canonical_cmp(owner, next) == Ordering::Less {
        after_owner && before_next
    } else {
        // The last NSEC in the zone wraps around to the apex.
        after_owner || before_next
    }
}

/// The longest common ancestor of two names.
fn common_ancestor(a: &str, b: &str) -> String {
    let la = name::split(a);
    let lb = name::split(b);
    let common = la
        .iter()
        .rev()
        .zip(lb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    la[la.len() - common..].join(".")
}

fn bitmap_denies(types: &[RecordType], qtype: RecordType) -> bool {
    !types.contains(&qtype) && !types.contains(&RecordType::CNAME)
}

/// NSEC proof that `qname` exists but has no `qtype` records.
pub fn nsec_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    nsecs(records).any(|(owner, _, types)| owner == qname && bitmap_denies(types, qtype))
}

/// A bitmap describing an unsigned delegation point: NS present, no DS,
/// and not a zone apex. Requiring NS stops an attacker from presenting
/// "no DS here" for an ordinary name inside a signed zone as proof that it
/// is an insecure zone cut.
fn is_insecure_delegation(types: &[RecordType]) -> bool {
    types.contains(&RecordType::NS)
        && !types.contains(&RecordType::DS)
        && !types.contains(&RecordType::SOA)
}

/// NSEC proof that `qname` does not exist and no wildcard could match it.
pub fn nsec_nxdomain(records: &[Record], qname: &str) -> bool {
    let Some((owner, next, _)) = nsecs(records).find(|(o, n, _)| nsec_covers(o, n, qname)) else {
        return false;
    };
    let ce_a = common_ancestor(qname, owner);
    let ce_b = common_ancestor(qname, next);
    let closest_encloser = if name::label_count(&ce_a) >= name::label_count(&ce_b) {
        ce_a
    } else {
        ce_b
    };
    let wildcard = name::join("*", &closest_encloser);
    nsecs(records).any(|(o, n, _)| o == wildcard || nsec_covers(o, n, &wildcard))
        && !nsecs(records).any(|(o, _, _)| o == wildcard)
}

/// RFC 5155 section 5 hash.
pub fn nsec3_hash(name: &str, salt: &[u8], iterations: u16) -> Option<Vec<u8>> {
    let mut input = name::to_wire(name).ok()?;
    let mut hash = Vec::new();
    for _ in 0..=iterations {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(&input);
        ctx.update(salt);
        hash = ctx.finish().as_ref().to_vec();
        input = hash.clone();
    }
    Some(hash)
}

/// Decoded owner hash and zone of an NSEC3 record.
fn nsec3_owner(rec: &Record) -> Option<(Vec<u8>, String)> {
    let labels = name::split(&rec.name);
    let first = labels.first()?.to_ascii_uppercase();
    let hash = BASE32HEX_NOPAD.decode(first.as_bytes()).ok()?;
    Some((hash, labels[1..].join(".")))
}

fn hash_for(n: &Nsec3, name: &str) -> Option<Vec<u8>> {
    if n.hash_algorithm != 1 || n.iterations > MAX_NSEC3_ITERATIONS {
        return None;
    }
    nsec3_hash(name, &n.salt, n.iterations)
}

pub fn nsec3_matches(rec: &Record, n: &Nsec3, name: &str) -> bool {
    let Some((owner_hash, zone)) = nsec3_owner(rec) else {
        return false;
    };
    name::is_subdomain(name, &zone) && hash_for(n, name).is_some_and(|h| h == owner_hash)
}

pub fn nsec3_covers(rec: &Record, n: &Nsec3, name: &str) -> bool {
    let Some((owner_hash, zone)) = nsec3_owner(rec) else {
        return false;
    };
    if !name::is_subdomain(name, &zone) {
        return false;
    }
    let Some(h) = hash_for(n, name) else {
        return false;
    };
    if owner_hash < n.next_hashed {
        owner_hash < h && h < n.next_hashed
    } else {
        h > owner_hash || h < n.next_hashed
    }
}

/// NSEC3 proof that `qname` exists without `qtype` records.
pub fn nsec3_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    nsec3s(records).any(|(rec, n)| nsec3_matches(rec, n, qname) && bitmap_denies(&n.types, qtype))
}

/// Closest-encloser proof (RFC 5155 section 8.3). Returns the closest
/// encloser and the covering NSEC3 of the next-closer name.
fn closest_encloser<'a>(
    records: &'a [Record],
    qname: &str,
    zone: &str,
) -> Option<(String, &'a Nsec3)> {
    let ancestors = name::ancestors(qname);
    for (i, candidate) in ancestors.iter().enumerate().skip(1) {
        if !name::is_subdomain(candidate, zone) {
            break;
        }
        if nsec3s(records).any(|(r, n)| nsec3_matches(r, n, candidate)) {
            let next_closer = &ancestors[i - 1];
            let cover = nsec3s(records).find(|(r, n)| nsec3_covers(r, n, next_closer))?;
            return Some((candidate.clone(), cover.1));
        }
    }
    None
}

/// NSEC3 proof that `qname` does not exist and no wildcard matches it.
pub fn nsec3_nxdomain(records: &[Record], qname: &str, zone: &str) -> bool {
    let Some((ce, _)) = closest_encloser(records, qname, zone) else {
        return false;
    };
    let wildcard = name::join("*", &ce);
    nsec3s(records).any(|(r, n)| nsec3_covers(r, n, &wildcard))
}

/// Proof that a wildcard-expanded answer was legitimate (RFC 4035 section
/// 5.3.4, RFC 5155 section 8.8): `owner` doesn't exist, so the wildcard at
/// its closest encloser applied. `sig_labels` is the RRSIG labels field,
/// i.e. the label count of that closest encloser.
pub fn wildcard_answer_proven(records: &[Record], owner: &str, sig_labels: u8) -> bool {
    let labels = sig_labels as usize;
    if labels >= name::label_count(owner) {
        return false;
    }
    let next_closer = name::suffix(owner, labels + 1);
    nsecs(records).any(|(o, n, _)| nsec_covers(o, n, owner))
        || nsec3s(records).any(|(rec, n)| nsec3_covers(rec, n, &next_closer))
}

/// NSEC proof of a NODATA answer synthesized from a wildcard: `qname`
/// doesn't exist, and the wildcard at its closest encloser lacks `qtype`.
pub fn nsec_wildcard_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    let Some((owner, next, _)) = nsecs(records).find(|(o, n, _)| nsec_covers(o, n, qname)) else {
        return false;
    };
    let ce_a = common_ancestor(qname, owner);
    let ce_b = common_ancestor(qname, next);
    let closest_encloser = if name::label_count(&ce_a) >= name::label_count(&ce_b) {
        ce_a
    } else {
        ce_b
    };
    let wildcard = name::join("*", &closest_encloser);
    nsecs(records).any(|(o, _, types)| o == wildcard && bitmap_denies(types, qtype))
}

/// NSEC3 version of [`nsec_wildcard_nodata`] (RFC 5155 section 8.7).
pub fn nsec3_wildcard_nodata(
    records: &[Record],
    qname: &str,
    qtype: RecordType,
    zone: &str,
) -> bool {
    let Some((ce, _)) = closest_encloser(records, qname, zone) else {
        return false;
    };
    let wildcard = name::join("*", &ce);
    nsec3s(records)
        .any(|(rec, n)| nsec3_matches(rec, n, &wildcard) && bitmap_denies(&n.types, qtype))
}

/// Proof that the delegation `child` has no DS records, making the child
/// zone provably insecure. Accepts NSEC/NSEC3 exact matches and NSEC3
/// opt-out spans (RFC 5155 section 6).
pub fn proves_no_ds(records: &[Record], child: &str, parent_zone: &str) -> bool {
    if nsecs(records).any(|(owner, _, types)| owner == child && is_insecure_delegation(types)) {
        return true;
    }
    if nsec3s(records)
        .any(|(rec, n)| nsec3_matches(rec, n, child) && is_insecure_delegation(&n.types))
    {
        return true;
    }
    matches!(
        closest_encloser(records, child, parent_zone),
        Some((_, cover)) if cover.flags & Nsec3::OPT_OUT != 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec3_hash_matches_rfc5155_appendix_a() {
        // H(example) with salt aabbccdd and 12 iterations.
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        let h = nsec3_hash("example", &salt, 12).unwrap();
        assert_eq!(
            BASE32HEX_NOPAD.encode(&h).to_ascii_lowercase(),
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
        );
        let h = nsec3_hash("a.example", &salt, 12).unwrap();
        assert_eq!(
            BASE32HEX_NOPAD.encode(&h).to_ascii_lowercase(),
            "35mthgpgcu1qg68fab165klnsnk3dpvl"
        );
    }

    #[test]
    fn no_ds_proof_requires_a_delegation_point() {
        let nsec = |types: Vec<RecordType>| {
            vec![Record::new(
                "child.example",
                300,
                RData::NSEC {
                    next: "d.example".into(),
                    types,
                },
            )]
        };
        let delegation = nsec(vec![RecordType::NS, RecordType::RRSIG, RecordType::NSEC]);
        assert!(proves_no_ds(&delegation, "child.example", "example"));
        // An ordinary name without NS is not a zone cut.
        let plain = nsec(vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC]);
        assert!(!proves_no_ds(&plain, "child.example", "example"));
        // A signed delegation is not insecure.
        let signed = nsec(vec![
            RecordType::NS,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ]);
        assert!(!proves_no_ds(&signed, "child.example", "example"));
    }

    #[test]
    fn nsec_cover_handles_wraparound() {
        assert!(nsec_covers("a.example", "c.example", "b.example"));
        assert!(!nsec_covers("a.example", "c.example", "d.example"));
        // Last NSEC: z.example -> example (apex).
        assert!(nsec_covers("z.example", "example", "zz.example"));
    }

    #[test]
    fn nsec_nxdomain_requires_wildcard_denial() {
        let rec = |owner: &str, next: &str| {
            Record::new(
                owner,
                300,
                RData::NSEC {
                    next: next.into(),
                    types: vec![RecordType::A],
                },
            )
        };
        // b.example does not exist: a.example -> c.example covers it, and the
        // apex NSEC example -> a.example covers *.example.
        let proof = vec![rec("a.example", "c.example"), rec("example", "a.example")];
        assert!(nsec_nxdomain(&proof, "b.example"));
        // Without the wildcard denial the proof is incomplete.
        assert!(!nsec_nxdomain(&proof[..1], "b.example"));
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
        Record::new(
            owner,
            60,
            RData::NSEC {
                next: next.into(),
                types: types.to_vec(),
            },
        )
    }

    #[test]
    fn wildcard_answers_need_a_no_closer_match_proof() {
        // Zone: example. *.example. www.example.
        let chain = vec![
            nsec("example", "*.example", &[RecordType::SOA, RecordType::NS]),
            nsec("*.example", "www.example", &[RecordType::A]),
            nsec("www.example", "example", &[RecordType::A]),
        ];
        // foo.example was expanded from *.example (RRSIG labels = 1).
        assert!(wildcard_answer_proven(&chain, "foo.example", 1));
        // Without the covering NSEC there's no proof...
        assert!(!wildcard_answer_proven(&chain[2..], "foo.example", 1));
        // ...and a name that exists can't be a wildcard expansion.
        assert!(!wildcard_answer_proven(&chain, "www.example", 1));
        // Labels must be fewer than the owner's.
        assert!(!wildcard_answer_proven(&chain, "foo.example", 2));

        assert!(nsec_wildcard_nodata(
            &chain,
            "foo.example",
            RecordType::AAAA
        ));
        assert!(!nsec_wildcard_nodata(&chain, "foo.example", RecordType::A));
    }
}
