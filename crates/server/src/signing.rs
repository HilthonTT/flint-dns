//! Online DNSSEC signing: keys on disk, signing zones as they load, and
//! deciding when signatures need refreshing.

use std::path::{Path, PathBuf};
use std::time::Duration;

use data_encoding::BASE64;
use oakdns_proto::dnssec::now;
use oakdns_proto::dnssec::sign::{Denial, SigningKey, sign_zone_with};
use oakdns_proto::time::serial_le;
use oakdns_proto::{RData, Record, RecordType};

#[derive(Clone, Debug)]
pub struct SigningConfig {
    /// Directory holding `<origin>.ksk.pk8` and `<origin>.zsk.pk8`; missing
    /// keys are generated.
    pub keys: PathBuf,
    pub denial: Denial,
    /// How long each signature is valid. Zones are re-signed when half of
    /// that time has passed, so published signatures always have at least
    /// half their validity left.
    pub validity: Duration,
}

/// Paths of a zone's key-signing and zone-signing keys.
pub fn key_paths(dir: &Path, origin: &str) -> (PathBuf, PathBuf) {
    let stem = if origin.is_empty() { "root" } else { origin };
    (
        dir.join(format!("{stem}.ksk.pk8")),
        dir.join(format!("{stem}.zsk.pk8")),
    )
}

/// Reads a base64 PKCS#8 key, or generates one (written with mode 0600).
pub fn load_or_create_key(path: &Path, ksk: bool) -> Result<SigningKey, String> {
    if path.exists() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let der = BASE64
            .decode(text.trim().as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return SigningKey::from_pkcs8(&der, ksk).map_err(|e| format!("{}: {e}", path.display()));
    }
    let key = SigningKey::generate(ksk).map_err(|e| e.to_string())?;
    write_private(path, &BASE64.encode(key.pkcs8()))?;
    tracing::info!(path = %path.display(), key_tag = key.key_tag(), ksk, "generated new key");
    Ok(key)
}

fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, format!("{contents}\n"))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Loads (or creates) both keys for a zone.
/// A new key-signing key logs the DS record to publish in the parent zone.
pub fn zone_keys(dir: &Path, origin: &str) -> Result<(SigningKey, SigningKey), String> {
    let (ksk_path, zsk_path) = key_paths(dir, origin);
    let new_ksk = !ksk_path.exists();
    let ksk = load_or_create_key(&ksk_path, true)?;
    if new_ksk {
        let ds = oakdns_proto::Record::new(
            origin.to_string(),
            3600,
            oakdns_proto::RData::DS(ksk.ds(origin)),
        );
        tracing::warn!(zone = %oakdns_proto::name::fqdn(origin), ds = %ds, "new key-signing key: publish this DS record in the parent zone");
    }
    Ok((ksk, load_or_create_key(&zsk_path, false)?))
}

fn is_dnssec_meta(t: RecordType) -> bool {
    matches!(
        t,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::DNSKEY
    )
}

/// The zone content that signing doesn't generate, with the SOA serial
/// zeroed, in a canonical order: two zones with equal views differ only in
/// their signatures and serial.
pub fn content_view(records: &[Record]) -> Vec<String> {
    let mut view: Vec<String> = records
        .iter()
        .filter(|r| !is_dnssec_meta(r.rtype()))
        .map(|r| {
            let mut r = r.clone();
            if let RData::SOA(s) = &mut r.rdata {
                s.serial = 0;
            }
            r.to_string()
        })
        .collect();
    view.sort();
    view
}

/// Signs `records`, first raising the SOA serial to at least `min_serial`
/// (in serial-number arithmetic).
pub fn sign(
    origin: &str,
    mut records: Vec<Record>,
    config: &SigningConfig,
    min_serial: Option<u32>,
) -> Result<Vec<Record>, String> {
    if let Some(min) = min_serial {
        for rec in records.iter_mut().filter(|r| r.name == origin) {
            if let RData::SOA(s) = &mut rec.rdata
                && serial_le(s.serial, min)
            {
                s.serial = min;
            }
        }
    }
    let (ksk, zsk) = zone_keys(&config.keys, origin)?;
    let validity = config.validity.as_secs().clamp(3600, u32::MAX as u64 / 2) as u32;
    let inception = now().wrapping_sub(3600);
    let expiration = now().wrapping_add(validity);
    sign_zone_with(
        origin,
        records,
        &ksk,
        &zsk,
        inception,
        expiration,
        &config.denial,
    )
    .map_err(|e| e.to_string())
}

/// The earliest signature expiration in a zone (Unix seconds), if signed.
pub fn earliest_expiration(records: &[Record]) -> Option<u32> {
    records
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::RRSIG(s) => Some(s.expiration),
            _ => None,
        })
        .min()
}

/// How long until the zone should be re-signed.
pub fn resign_after(records: &[Record], validity: Duration) -> Duration {
    let Some(expiration) = earliest_expiration(records) else {
        return Duration::ZERO;
    };
    let half = validity.as_secs() / 2;
    let due = (expiration as u64).saturating_sub(half);
    Duration::from_secs(due.saturating_sub(now() as u64))
}
