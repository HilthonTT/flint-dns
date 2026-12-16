//! Zone lifecycle: loading primary zones from files, reloading them, sending
//! NOTIFY to secondaries when they change, and keeping secondary zones in
//! sync with their primaries (SOA refresh/retry/expire timers, NOTIFY,
//! AXFR).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oakdns_proto::time::serial_le;
use oakdns_proto::{Record, name, zonefile};
use tokio::time::Instant;

use crate::acl::Acl;
use crate::authority::{Zone, ZoneSet};
use crate::handler::Handler;
use crate::transfer;

const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_REFRESH: Duration = Duration::from_secs(30);
const MAX_REFRESH: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug)]
pub struct ZoneConfig {
    pub origin: String,
    pub source: ZoneSource,
    /// Clients allowed to transfer the zone.
    pub allow_transfer: Acl,
    /// Servers to NOTIFY when the zone changes.
    pub notify: Vec<SocketAddr>,
}

#[derive(Clone, Debug)]
pub enum ZoneSource {
    /// Loaded from a zone file.
    Primary { file: PathBuf },
    /// Transferred from `primaries`. When `file` is set, the latest copy is
    /// saved there and used at startup until the first refresh.
    Secondary {
        primaries: Vec<SocketAddr>,
        file: Option<PathBuf>,
    },
}

pub struct ZoneManager {
    configs: Vec<ZoneConfig>,
    handler: Arc<Handler>,
    /// Serializes reloads.
    reload_lock: Mutex<()>,
}

impl ZoneConfig {
    fn load(&self) -> Result<Option<Zone>, String> {
        let zone = match &self.source {
            ZoneSource::Primary { file } => Zone::load(&self.origin, file)?,
            ZoneSource::Secondary {
                file: Some(file), ..
            } if file.exists() => match Zone::load(&self.origin, file) {
                Ok(zone) => zone,
                Err(e) => {
                    tracing::warn!("ignoring saved copy of secondary zone: {e}");
                    return Ok(None);
                }
            },
            ZoneSource::Secondary { .. } => return Ok(None),
        };
        Ok(Some(zone.with_transfer_acl(self.allow_transfer.clone())))
    }

    fn is_primary(&self) -> bool {
        matches!(self.source, ZoneSource::Primary { .. })
    }
}

/// Loads every zone that can be loaded from disk: primary zones (errors are
/// fatal) and saved copies of secondary zones.
pub fn load_zones(configs: &[ZoneConfig]) -> Result<ZoneSet, String> {
    let mut zones = Vec::new();
    for config in configs {
        if let Some(zone) = config.load()? {
            zones.push(zone);
        }
    }
    ZoneSet::new(zones)
}

impl ZoneManager {
    pub fn new(configs: Vec<ZoneConfig>, handler: Arc<Handler>) -> Arc<ZoneManager> {
        Arc::new(ZoneManager {
            configs,
            handler,
            reload_lock: Mutex::new(()),
        })
    }

    /// Starts the secondary refresh loops and announces primary zones to
    /// their secondaries.
    pub fn start(self: &Arc<Self>) {
        let zones = self.handler.zones();
        for config in &self.configs {
            match &config.source {
                ZoneSource::Primary { .. } => {
                    if let Some(zone) = zones.get(&config.origin) {
                        self.send_notifies(config, zone);
                    }
                }
                ZoneSource::Secondary { primaries, .. } => {
                    let wake = Arc::new(tokio::sync::Notify::new());
                    self.handler.register_secondary(
                        &config.origin,
                        primaries.iter().map(|p| p.ip()).collect(),
                        wake.clone(),
                    );
                    tokio::spawn(self.clone().run_secondary(config.clone(), wake));
                }
            }
        }
    }

    /// Re-reads primary zone files. All of them must load, or nothing
    /// changes. Changed zones are announced with NOTIFY.
    pub fn reload(&self) -> Result<usize, String> {
        let _guard = self.reload_lock.lock().expect("reload lock");
        let mut loaded = Vec::new();
        for config in self.configs.iter().filter(|c| c.is_primary()) {
            if let Some(zone) = config.load()? {
                loaded.push((config, Arc::new(zone)));
            }
        }
        let before = self.handler.zones();
        for (config, zone) in &loaded {
            let changed = before
                .get(&config.origin)
                .is_none_or(|old| old.serial() != zone.serial());
            self.handler.put_zone(zone.clone());
            if changed {
                self.send_notifies(config, zone);
            }
        }
        Ok(loaded.len())
    }

    fn send_notifies(&self, config: &ZoneConfig, zone: &Zone) {
        for target in config.notify.iter().copied() {
            let soa = zone.soa().clone();
            tokio::spawn(async move {
                match transfer::notify(target, &soa, QUERY_TIMEOUT).await {
                    Ok(()) => tracing::info!(%target, zone = %name::fqdn(&soa.name), "NOTIFY sent"),
                    Err(e) => {
                        tracing::warn!(%target, zone = %name::fqdn(&soa.name), error = %e, "NOTIFY failed")
                    }
                }
            });
        }
    }

    async fn run_secondary(self: Arc<Self>, config: ZoneConfig, wake: Arc<tokio::sync::Notify>) {
        let ZoneSource::Secondary { primaries, file } = &config.source else {
            return;
        };
        let mut last_success = Instant::now();
        loop {
            let current = self.handler.zones().get(&config.origin).cloned();
            let wait = match self.refresh(&config, primaries, current.as_deref()).await {
                Ok(new_zone) => {
                    last_success = Instant::now();
                    if let Some(zone) = new_zone {
                        let zone = Arc::new(zone);
                        if let Some(path) = file
                            && let Err(e) = save_zone(path, &zone.records())
                        {
                            tracing::warn!(path = %path.display(), error = %e, "cannot save secondary zone");
                        }
                        self.handler.put_zone(zone.clone());
                        self.send_notifies(&config, &zone);
                    }
                    let refresh = self
                        .handler
                        .zones()
                        .get(&config.origin)
                        .map(|z| z.timers().0);
                    Duration::from_secs(refresh.unwrap_or(300) as u64)
                }
                Err(e) => {
                    tracing::warn!(zone = %name::fqdn(&config.origin), error = %e, "zone refresh failed");
                    if let Some(zone) = &current {
                        let expire = Duration::from_secs(zone.timers().2 as u64);
                        if last_success.elapsed() >= expire {
                            tracing::error!(zone = %name::fqdn(&config.origin), "zone expired; no longer serving it");
                            self.handler.remove_zone(&config.origin);
                        }
                    }
                    let retry = current.as_ref().map(|z| z.timers().1);
                    Duration::from_secs(retry.unwrap_or(60) as u64)
                }
            };
            let wait = wait.clamp(MIN_REFRESH, MAX_REFRESH);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = wake.notified() => {}
            }
        }
    }

    /// Checks the primaries' serial and transfers the zone if it is newer.
    async fn refresh(
        &self,
        config: &ZoneConfig,
        primaries: &[SocketAddr],
        current: Option<&Zone>,
    ) -> Result<Option<Zone>, String> {
        let mut errors = Vec::new();
        for primary in primaries.iter().copied() {
            let serial = match transfer::fetch_serial(primary, &config.origin, QUERY_TIMEOUT).await
            {
                Ok(s) => s,
                Err(e) => {
                    errors.push(format!("{primary}: {e}"));
                    continue;
                }
            };
            if let Some(zone) = current
                && serial_le(serial, zone.serial())
            {
                return Ok(None);
            }
            match transfer::axfr(primary, &config.origin, TRANSFER_TIMEOUT).await {
                Ok(records) => {
                    let zone = Zone::new(&config.origin, records)?
                        .with_transfer_acl(config.allow_transfer.clone());
                    tracing::info!(
                        zone = %name::fqdn(&config.origin), %primary,
                        serial = zone.serial(), records = zone.record_count(), "zone transferred in"
                    );
                    return Ok(Some(zone));
                }
                Err(e) => errors.push(format!("{primary}: {e}")),
            }
        }
        Err(errors.join("; "))
    }
}

/// Writes records as a zone file, atomically.
pub fn save_zone(path: &std::path::Path, records: &[Record]) -> std::io::Result<()> {
    let mut text = String::new();
    for rec in records {
        text.push_str(&rec.to_string());
        text.push('\n');
    }
    // Make sure what we write can be read back.
    if let Some(first) = records.first() {
        zonefile::parse(&text, &first.name, "saved zone")
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}
