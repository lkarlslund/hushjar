//! Website icons for logins, from the account server's icon service: the
//! same small pictures Bitwarden's own apps show. Asking for one tells the
//! server which website a login is for, so callers offer a way to turn it
//! off, and only public website names are ever asked for.

use std::io::Read;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use crate::api::Server;

/// Icons larger than this are not read.
pub const MAX_ICON_BYTES: u64 = 256 * 1024;

impl Server {
    /// Where the server's icon service is. Bitwarden's cloud runs it on its
    /// own host (`icons.bitwarden.net` for bitwarden.com); self-hosted
    /// servers, Vaultwarden included, serve it under `/icons`. Derived, so
    /// saved profiles need no new field.
    pub fn icons(&self) -> String {
        if let Some(region) = self.api.strip_prefix("https://api.bitwarden.") {
            let region = if region == "com" { "net" } else { region };
            return format!("https://icons.bitwarden.{region}");
        }
        let base = self.api.strip_suffix("/api").unwrap_or(&self.api);
        format!("{base}/icons")
    }
}

/// The website name to ask the icon service about for a login address, as
/// Bitwarden's apps derive it: the host of an http(s) address, or of a bare
/// name with a dot in it. `None` for anything that isn't a public website
/// name: app links, IP addresses, `localhost` and names without a dot, which
/// would only tell the server about private networks.
pub fn website(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let lower = uri.to_ascii_lowercase();
    let rest = if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        rest
    } else {
        // A bare name: "example.org" or "example.org:8080/path", but not
        // another scheme ("mailto:", "androidapp://") or an address.
        let authority = lower.split(['/', '?', '#']).next().unwrap_or_default();
        let port_only = authority
            .split_once(':')
            .is_none_or(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()));
        if lower.contains("://") || authority.contains('@') || !port_only {
            return None;
        }
        lower.as_str()
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_string();
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    if host.is_empty()
        || !host.contains('.')
        || !host.chars().all(valid)
        || host.split('.').any(str::is_empty)
        || host.parse::<IpAddr>().is_ok()
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return None;
    }
    Some(host)
}

#[derive(Debug, thiserror::Error)]
pub enum IconError {
    #[error("the icon service could not be reached: {0}")]
    Network(String),
    #[error("the icon is larger than {MAX_ICON_BYTES} bytes")]
    TooLarge,
}

/// Fetches the icon of `website` from the icon service at `icons` (see
/// [`Server::icons`]). `Ok(None)` when the service has none.
pub fn fetch(icons: &str, website: &str) -> Result<Option<Vec<u8>>, IconError> {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    let agent = AGENT.get_or_init(|| {
        ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(15)))
                .http_status_as_error(false)
                .user_agent(format!("Hushjar/{}", crate::VERSION))
                .build(),
        )
    });
    let response = agent
        .get(format!("{icons}/{website}/icon.png"))
        .call()
        .map_err(|e| IconError::Network(e.to_string()))?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_ICON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| IconError::Network(e.to_string()))?;
    if bytes.len() as u64 > MAX_ICON_BYTES {
        return Err(IconError::TooLarge);
    }
    Ok((!bytes.is_empty() && !is_placeholder(&bytes)).then_some(bytes))
}

/// SHA-256 of Vaultwarden's grey globe, which it sends (with success) for
/// any website it has no icon for, or for all of them when icon downloads
/// are turned off. Treated as no icon, so the item's type shows instead.
const VAULTWARDEN_PLACEHOLDER: [u8; 32] = [
    0x01, 0xd7, 0xdd, 0xb3, 0xc3, 0xc4, 0x6c, 0xa2, 0x4f, 0x7d, 0x91, 0x1a, 0xbd, 0x32, 0x84, 0x9a,
    0xa1, 0x96, 0x27, 0xc8, 0xbe, 0x51, 0x52, 0x73, 0xbd, 0xfb, 0x98, 0x10, 0x04, 0x60, 0xaa, 0xcb,
];

fn is_placeholder(bytes: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).as_slice() == VAULTWARDEN_PLACEHOLDER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_services_per_server() {
        let at = |s: &str| Server::parse(s).unwrap().icons();
        assert_eq!(at("bitwarden.com"), "https://icons.bitwarden.net");
        assert_eq!(at("bitwarden.eu"), "https://icons.bitwarden.eu");
        assert_eq!(at("vault.example.org"), "https://vault.example.org/icons");
        assert_eq!(
            at("https://example.org/vault/"),
            "https://example.org/vault/icons"
        );
    }

    #[test]
    fn only_public_website_names_are_asked_for() {
        let w = |s: &str| website(s);
        assert_eq!(w("https://github.com/login").as_deref(), Some("github.com"));
        assert_eq!(
            w("http://Example.ORG:8080/x").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            w("accounts.example.org").as_deref(),
            Some("accounts.example.org")
        );
        assert_eq!(
            w("https://user@example.org").as_deref(),
            Some("example.org")
        );
        assert_eq!(w("example.org.").as_deref(), Some("example.org"));
        assert_eq!(w("example.org:8443/x").as_deref(), Some("example.org"));
        for private in [
            "http://192.168.1.1",
            "10.0.0.2",
            "https://[::1]/",
            "http://localhost:3000",
            "https://router",
            "nas.local",
            "dev.localhost",
            "androidapp://com.example.app",
            "iosapp://com.example",
            "ftp://files.example.org",
            "mailto:me@example.org",
            "",
            "https://exa mple.org",
            "https://a..b",
        ] {
            assert_eq!(w(private), None, "{private}");
        }
    }
}
