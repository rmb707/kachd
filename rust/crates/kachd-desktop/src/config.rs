//! Persisted app configuration (server URL + device token) and server URL normalisation.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Used when nothing else is configured: a server on this machine.
pub const FALLBACK_SERVER_URL: &str = "http://127.0.0.1:8080";

/// Compile-time default for packagers (`KACHD_DEFAULT_SERVER_URL=https://chat.example cargo build`).
const COMPILED_DEFAULT_SERVER_URL: Option<&str> = option_env!("KACHD_DEFAULT_SERVER_URL");

/// Where a fresh install points: `KACHD_DEFAULT_SERVER_URL` at runtime, then the same value
/// baked in at build time, then [`FALLBACK_SERVER_URL`]. (`KACHD_SERVER_URL` is the older
/// runtime name and still works.) Invalid values are skipped, never trusted.
pub fn default_server_url() -> String {
    pick_default_server(
        std::env::var("KACHD_DEFAULT_SERVER_URL").ok().as_deref(),
        std::env::var("KACHD_SERVER_URL").ok().as_deref(),
        COMPILED_DEFAULT_SERVER_URL,
    )
}

fn pick_default_server(runtime: Option<&str>, legacy: Option<&str>, compiled: Option<&str>) -> String {
    [runtime, legacy, compiled]
        .into_iter()
        .flatten()
        .find_map(|u| normalize_server_url(u).ok())
        .unwrap_or_else(|| FALLBACK_SERVER_URL.to_string())
}
const MAX_RECENT: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("Enter your server address.")]
    Empty,
    #[error("That doesn't look like a server address.")]
    Invalid,
    #[error("Only http:// and https:// servers are supported.")]
    Scheme,
    #[error("Remove the username and password from the address.")]
    Credentials,
}

pub(crate) fn is_local_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => *d == "localhost" || d.ends_with(".local") || d.ends_with(".lan"),
        Host::Ipv4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Turns whatever the user typed into a canonical origin (`scheme://host[:port]`, no
/// trailing slash, no path/query/fragment).
///
/// Bare hosts get `https://`, except loopback/LAN hosts which get `http://` so a
/// self-hosted dev server just works.
pub fn normalize_server_url(input: &str) -> Result<String, UrlError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(UrlError::Empty);
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        let probe = Url::parse(&format!("https://{raw}")).map_err(|_| UrlError::Invalid)?;
        let local = probe.host().is_some_and(|h| is_local_host(&h));
        format!("{}://{raw}", if local { "http" } else { "https" })
    };
    let url = Url::parse(&with_scheme).map_err(|_| UrlError::Invalid)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlError::Scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::Credentials);
    }
    let host = url.host_str().ok_or(UrlError::Invalid)?;
    let mut origin = format!("{}://", url.scheme());
    if host.contains(':') {
        origin.push_str(&format!("[{host}]"));
    } else {
        origin.push_str(host);
    }
    if let Some(port) = url.port() {
        origin.push_str(&format!(":{port}"));
    }
    Ok(origin)
}

/// `http(s)://host` -> `ws(s)://host` + path.
pub fn websocket_url(origin: &str, path: &str) -> Result<Url, UrlError> {
    let mut url = Url::parse(origin).map_err(|_| UrlError::Invalid)?;
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        _ => return Err(UrlError::Scheme),
    };
    url.set_scheme(scheme).map_err(|_| UrlError::Scheme)?;
    url.set_path(if path.starts_with('/') { path } else { "/api/v1/ws" });
    Ok(url)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub token: Option<String>,
    pub recent_servers: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: default_server_url(),
            token: None,
            recent_servers: Vec::new(),
        }
    }
}

impl Config {
    /// Remember a server (most recent first, deduplicated, bounded).
    pub fn remember_server(&mut self, url: &str) {
        self.recent_servers.retain(|s| s != url);
        self.recent_servers.insert(0, url.to_string());
        self.recent_servers.truncate(MAX_RECENT);
    }

    pub fn default_path() -> Option<PathBuf> {
        if let Ok(dir) = std::env::var("KACHD_CONFIG_DIR") {
            return Some(PathBuf::from(dir).join("desktop.json"));
        }
        directories::ProjectDirs::from("com", "Kachd", "Kachd Desktop")
            .map(|d| d.config_dir().join("desktop.json"))
    }

    pub fn load_from(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Config>(&b).ok())
            .unwrap_or_default()
    }

    pub fn load() -> Self {
        Self::default_path().map(|p| Self::load_from(&p)).unwrap_or_default()
    }

    /// Atomic write; owner-only permissions on Unix because the file holds a device token.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    pub fn save(&self) {
        if let Some(path) = Self::default_path() {
            if let Err(err) = self.save_to(&path) {
                tracing::warn!(%err, "could not persist desktop config");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_public_hosts_get_https() {
        assert_eq!(normalize_server_url("chat.example.com").unwrap(), "https://chat.example.com");
        assert_eq!(normalize_server_url("  Chat.Example.com/  ").unwrap(), "https://chat.example.com");
    }

    #[test]
    fn local_hosts_get_http() {
        assert_eq!(normalize_server_url("localhost:8080").unwrap(), "http://localhost:8080");
        assert_eq!(normalize_server_url("127.0.0.1:8080").unwrap(), "http://127.0.0.1:8080");
        assert_eq!(normalize_server_url("192.168.1.20:9000").unwrap(), "http://192.168.1.20:9000");
    }

    #[test]
    fn paths_queries_and_default_ports_are_stripped() {
        assert_eq!(
            normalize_server_url("https://kachd.example.com:443/app/?x=1#frag").unwrap(),
            "https://kachd.example.com"
        );
        assert_eq!(
            normalize_server_url("http://host.example.com:8080/api/v1").unwrap(),
            "http://host.example.com:8080"
        );
    }

    #[test]
    fn default_server_prefers_runtime_then_compiled_then_localhost() {
        assert_eq!(pick_default_server(Some("chat.example.com"), None, Some("other.example")), "https://chat.example.com");
        assert_eq!(pick_default_server(None, Some("http://10.0.0.5:9000/"), None), "http://10.0.0.5:9000");
        assert_eq!(pick_default_server(None, None, Some("self.example.org/")), "https://self.example.org");
        // Garbage is skipped rather than trusted.
        assert_eq!(pick_default_server(Some("ftp://x"), Some("  "), Some("ok.example")), "https://ok.example");
        assert_eq!(pick_default_server(None, None, None), FALLBACK_SERVER_URL);
        assert_eq!(FALLBACK_SERVER_URL, "http://127.0.0.1:8080");
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(normalize_server_url("   "), Err(UrlError::Empty));
        assert_eq!(normalize_server_url("ftp://example.com"), Err(UrlError::Scheme));
        assert_eq!(normalize_server_url("https://user:pw@example.com"), Err(UrlError::Credentials));
        assert!(normalize_server_url("http://").is_err());
    }

    #[test]
    fn websocket_url_follows_scheme() {
        assert_eq!(websocket_url("https://a.example", "/api/v1/ws").unwrap().as_str(), "wss://a.example/api/v1/ws");
        assert_eq!(websocket_url("http://127.0.0.1:8080", "/x").unwrap().as_str(), "ws://127.0.0.1:8080/x");
        assert_eq!(websocket_url("http://h", "bad").unwrap().path(), "/api/v1/ws");
    }

    #[test]
    fn config_round_trips_and_bounds_recent_servers() {
        let dir = std::env::temp_dir().join(format!("kachd-desktop-cfg-{}", uuid::Uuid::new_v4()));
        let path = dir.join("desktop.json");
        let mut cfg = Config { server_url: "https://a.example".into(), token: Some("tok".into()), recent_servers: vec![] };
        for i in 0..10 {
            cfg.remember_server(&format!("https://s{i}.example"));
        }
        cfg.remember_server("https://s9.example");
        assert_eq!(cfg.recent_servers.len(), MAX_RECENT);
        assert_eq!(cfg.recent_servers[0], "https://s9.example");
        cfg.save_to(&path).unwrap();
        assert_eq!(Config::load_from(&path), cfg);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn corrupt_config_falls_back_to_defaults() {
        let dir = std::env::temp_dir().join(format!("kachd-desktop-bad-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("desktop.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(Config::load_from(&path).token.is_none());
        std::fs::remove_dir_all(dir).ok();
    }
}
