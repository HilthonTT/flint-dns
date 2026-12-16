//! TOML configuration file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use oakdns_resolver::{CacheConfig, ROOT_HINTS, ResolverConfig};
use oakdns_server::{RateLimitConfig, ServerConfig};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerSection,
    pub recursion: RecursionSection,
    pub cache: CacheSection,
    pub rate_limit: RateLimitSection,
    pub zones: Vec<ZoneSection>,
    /// Directory the config was loaded from; relative zone paths resolve
    /// against it.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    pub listen: Vec<SocketAddr>,
    pub max_udp_payload: u16,
    pub max_concurrent_queries: usize,
    pub max_tcp_connections: usize,
    pub tcp_idle_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecursionSection {
    pub enabled: bool,
    /// Clients allowed to use recursion (CIDR notation).
    pub allow: Vec<String>,
    /// Forward to these resolvers instead of resolving from the root.
    pub forwarders: Vec<String>,
    pub dnssec_validation: bool,
    pub query_timeout_ms: u64,
    pub ipv6: bool,
    pub max_queries_per_request: u32,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheSection {
    pub max_entries: usize,
    pub max_ttl_secs: u32,
    pub min_ttl_secs: u32,
    pub max_negative_ttl_secs: u32,
}

/// Response rate limiting and per-client query quotas.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSection {
    pub responses_per_second: u32,
    pub slip: u32,
    pub queries_per_second: u32,
    pub ipv4_prefix_len: u8,
    pub ipv6_prefix_len: u8,
}

impl Default for RateLimitSection {
    fn default() -> Self {
        let d = RateLimitConfig::default();
        RateLimitSection {
            responses_per_second: d.responses_per_second,
            slip: d.slip,
            queries_per_second: d.queries_per_second,
            ipv4_prefix_len: d.ipv4_prefix_len,
            ipv6_prefix_len: d.ipv6_prefix_len,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneSection {
    pub origin: String,
    pub file: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: ServerSection::default(),
            recursion: RecursionSection::default(),
            cache: CacheSection::default(),
            rate_limit: RateLimitSection::default(),
            zones: Vec::new(),
            base_dir: PathBuf::from("."),
        }
    }
}

impl Default for ServerSection {
    fn default() -> Self {
        let defaults = ServerConfig::default();
        ServerSection {
            listen: defaults.listen,
            max_udp_payload: 1232,
            max_concurrent_queries: defaults.max_concurrent_queries,
            max_tcp_connections: defaults.max_tcp_connections,
            tcp_idle_timeout_secs: defaults.tcp_idle_timeout.as_secs(),
        }
    }
}

impl Default for RecursionSection {
    fn default() -> Self {
        let defaults = ResolverConfig::default();
        RecursionSection {
            enabled: true,
            allow: ["127.0.0.0/8", "::1/128"].map(String::from).to_vec(),
            forwarders: Vec::new(),
            dnssec_validation: defaults.dnssec_validation,
            query_timeout_ms: defaults.query_timeout.as_millis() as u64,
            ipv6: defaults.ipv6,
            max_queries_per_request: defaults.max_queries_per_request,
        }
    }
}

impl Default for CacheSection {
    fn default() -> Self {
        let defaults = CacheConfig::default();
        CacheSection {
            max_entries: defaults.max_entries,
            max_ttl_secs: defaults.max_ttl,
            min_ttl_secs: defaults.min_ttl,
            max_negative_ttl_secs: defaults.max_negative_ttl,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        config.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.server.listen.is_empty() {
            return Err("server.listen must contain at least one address".into());
        }
        if self.server.max_udp_payload < 512 {
            return Err("server.max_udp_payload must be at least 512".into());
        }
        if self.server.max_concurrent_queries == 0 || self.server.max_tcp_connections == 0 {
            return Err("server limits must be greater than zero".into());
        }
        if self.rate_limit.ipv4_prefix_len > 32 || self.rate_limit.ipv6_prefix_len > 128 {
            return Err(
                "rate_limit prefix lengths must be at most 32 (IPv4) and 128 (IPv6)".into(),
            );
        }
        if self.cache.max_entries == 0 {
            return Err("cache.max_entries must be greater than zero".into());
        }
        if !self.recursion.enabled && self.zones.is_empty() {
            return Err(
                "nothing to serve: recursion is disabled and no zones are configured".into(),
            );
        }
        self.forwarders()?;
        Ok(())
    }

    pub fn zone_path(&self, zone: &ZoneSection) -> PathBuf {
        if zone.file.is_absolute() {
            zone.file.clone()
        } else {
            self.base_dir.join(&zone.file)
        }
    }

    /// Forwarders as socket addresses; a bare IP means port 53.
    pub fn forwarders(&self) -> Result<Vec<SocketAddr>, String> {
        self.recursion
            .forwarders
            .iter()
            .map(|f| {
                f.parse::<SocketAddr>()
                    .or_else(|_| {
                        f.parse::<std::net::IpAddr>()
                            .map(|ip| SocketAddr::new(ip, 53))
                    })
                    .map_err(|_| format!("invalid forwarder address {f:?}"))
            })
            .collect()
    }

    pub fn server_config(&self) -> ServerConfig {
        ServerConfig {
            listen: self.server.listen.clone(),
            max_concurrent_queries: self.server.max_concurrent_queries,
            max_tcp_connections: self.server.max_tcp_connections,
            tcp_idle_timeout: Duration::from_secs(self.server.tcp_idle_timeout_secs),
        }
    }

    pub fn rate_limit_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            responses_per_second: self.rate_limit.responses_per_second,
            slip: self.rate_limit.slip,
            queries_per_second: self.rate_limit.queries_per_second,
            ipv4_prefix_len: self.rate_limit.ipv4_prefix_len,
            ipv6_prefix_len: self.rate_limit.ipv6_prefix_len,
            ..RateLimitConfig::default()
        }
    }

    pub fn resolver_config(&self) -> Result<ResolverConfig, String> {
        Ok(ResolverConfig {
            forwarders: self.forwarders()?,
            root_hints: ROOT_HINTS
                .iter()
                .map(|s| s.parse().expect("valid IP"))
                .collect(),
            dnssec_validation: self.recursion.dnssec_validation,
            query_timeout: Duration::from_millis(self.recursion.query_timeout_ms),
            ipv6: self.recursion.ipv6,
            upstream_port: 53,
            max_queries_per_request: self.recursion.max_queries_per_request,
            cache: CacheConfig {
                max_entries: self.cache.max_entries,
                max_ttl: self.cache.max_ttl_secs,
                min_ttl: self.cache.min_ttl_secs,
                max_negative_ttl: self.cache.max_negative_ttl_secs,
                ..CacheConfig::default()
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/oakdns.toml");
        let config = Config::load(&path).unwrap();
        assert!(config.recursion.enabled);
        assert!(!config.zones.is_empty());
        assert!(config.zone_path(&config.zones[0]).exists());
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(toml::from_str::<Config>("[server]\nlisen = []\n").is_err());
        let mut c: Config =
            toml::from_str("[recursion]\nforwarders = [\"1.1.1.1\", \"[::1]:5353\"]\n").unwrap();
        assert_eq!(c.forwarders().unwrap()[0].port(), 53);
        c.recursion.forwarders.push("nope".into());
        assert!(c.forwarders().is_err());
        let c: Config = toml::from_str("[recursion]\nenabled = false\n").unwrap();
        assert!(c.validate().is_err());
    }
}
