//! Runtime configuration from environment. No secrets are needed or stored.

use std::net::SocketAddr;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    /// Exact allowed `Origin` values (origin is not authorization).
    pub allowed_origins: Vec<String>,
    /// Allow any http://localhost / 127.0.0.1 origin (development only).
    pub allow_localhost: bool,
    pub max_live_shares: usize,
    pub max_sockets: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".parse().expect("static"),
            allowed_origins: Vec::new(),
            allow_localhost: true,
            max_live_shares: 500,
            max_sockets: 4096,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let mut c = Self::default();
        if let Ok(v) = std::env::var("PEERZILLA_BIND") {
            c.bind = v
                .parse()
                .map_err(|_| "PEERZILLA_BIND must be host:port".to_owned())?;
        }
        if let Ok(v) = std::env::var("PEERZILLA_ALLOWED_ORIGINS") {
            c.allowed_origins = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if c.allowed_origins.iter().any(|o| o == "*") {
                return Err("wildcard origin is not permitted".into());
            }
        }
        if let Ok(v) = std::env::var("PEERZILLA_ALLOW_LOCALHOST") {
            c.allow_localhost = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("PEERZILLA_MAX_LIVE_SHARES") {
            c.max_live_shares = v
                .parse()
                .map_err(|_| "PEERZILLA_MAX_LIVE_SHARES must be a number".to_owned())?;
        }
        Ok(c)
    }

    pub fn origin_allowed(&self, origin: Option<&str>) -> bool {
        let Some(o) = origin else { return false };
        if self.allowed_origins.iter().any(|a| a == o) {
            return true;
        }
        if self.allow_localhost {
            for prefix in [
                "http://localhost",
                "http://127.0.0.1",
                "https://localhost",
                "https://127.0.0.1",
            ] {
                if let Some(rest) = o.strip_prefix(prefix) {
                    return rest.is_empty()
                        || (rest.starts_with(':')
                            && rest[1..].bytes().all(|b| b.is_ascii_digit()));
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        let mut c = Config {
            allow_localhost: false,
            ..Config::default()
        };
        c.allowed_origins = vec!["https://example.github.io".into()];
        assert!(c.origin_allowed(Some("https://example.github.io")));
        assert!(!c.origin_allowed(Some("https://example.github.io.evil")));
        assert!(!c.origin_allowed(None));
        assert!(!c.origin_allowed(Some("http://localhost:8080")));
        c.allow_localhost = true;
        assert!(c.origin_allowed(Some("http://localhost:8080")));
        assert!(!c.origin_allowed(Some("http://localhost.evil.com")));
        assert!(!c.origin_allowed(Some("http://localhost:80x")));
    }
}
