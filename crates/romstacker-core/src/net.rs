//! A locked-down HTTP client.
//!
//! * HTTPS only, modern TLS via rustls (no OpenSSL dependency).
//! * Only talks to an explicit allow-list of hosts — including after redirects.
//! * No cookies, no credentials, no tracking headers; a plain User-Agent.
//! * Response bodies are size-capped while streaming, so a hostile or broken
//!   server can't fill the disk or memory.
//! * Names must resolve to public internet addresses: never this computer,
//!   the local network or link-local addresses (checked for every connection,
//!   after redirects too, and also when a proxy is used).

use futures::StreamExt;
use std::time::Duration;
use thiserror::Error;
use url::Url;

/// The only hosts RomStacker will ever contact.
pub const ALLOWED_HOSTS: &[&str] = &[
    "thumbnails.libretro.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "gamesdb.launchbox-app.com",
    "images.launchbox-app.com",
    // Android's USB tool (platform-tools), only when you ask to send games to a handheld.
    "dl.google.com",
];
/// ScreenScraper serves its API and media from several sub-domains.
pub const ALLOWED_DOMAIN_SUFFIXES: &[&str] = &[".screenscraper.fr"];

/// Largest image we accept (libretro art is typically 50 KB – 2 MB; the
/// biggest LaunchBox fan art is ~10 MB).
pub const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Largest video we accept.
pub const MAX_VIDEO_BYTES: usize = 150 * 1024 * 1024;
/// Largest manual we accept.
pub const MAX_MANUAL_BYTES: usize = 200 * 1024 * 1024;
/// Largest index / listing we accept.
pub const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("host not allowed: {0}")]
    HostNotAllowed(String),
    #[error("not found")]
    NotFound,
    #[error("rate limited by server, try again later")]
    RateLimited,
    #[error("response too large (>{0} bytes)")]
    TooLarge(usize),
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("network error: {0}")]
    Transport(String),
}

#[cfg(test)]
thread_local! {
    /// One extra allowed site, for tests only.
    static TEST_EXTRA_HOST: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub fn host_allowed(url: &Url) -> bool {
    #[cfg(test)]
    if url.scheme() == "https" && TEST_EXTRA_HOST.with(|h| h.borrow().as_deref() == url.host_str())
    {
        return true;
    }
    url.scheme() == "https"
        && url
            .host_str()
            .map(|h| {
                ALLOWED_HOSTS.contains(&h)
                    || h == "screenscraper.fr"
                    || ALLOWED_DOMAIN_SUFFIXES.iter().any(|s| h.ends_with(s))
            })
            .unwrap_or(false)
}

/// Is this an address on the public internet? (Not this computer, a local
/// network, link-local, shared carrier space, multicast or reserved.)
pub fn ip_is_public(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return ip_is_public(IpAddr::V4(v4));
            }
            let seg = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (seg[0] & 0xFE00) == 0xFC00 // unique local fc00::/7
                || (seg[0] & 0xFFC0) == 0xFE80 // link-local fe80::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0DB8) // documentation
                || (seg[0] == 0x0064 && seg[1] == 0xFF9B && seg[2] == 0x0001)) // local-use NAT64
                && embedded_v4(&v).is_none_or(|v4| ip_is_public(IpAddr::V4(v4)))
        }
    }
}

/// The IPv4 address inside a NAT64 (64:ff9b::/96) or 6to4 (2002::/16)
/// address: those are judged by the IPv4 address they carry.
fn embedded_v4(v: &std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let o = v.octets();
    let seg = v.segments();
    if seg[0] == 0x0064 && seg[1] == 0xFF9B && seg[2..6] == [0, 0, 0, 0] {
        Some(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else if seg[0] == 0x2002 {
        Some(std::net::Ipv4Addr::new(o[2], o[3], o[4], o[5]))
    } else {
        None
    }
}

/// Names of proxies set in the environment (these may be on the local
/// network; the sites themselves are still checked, see `check_resolves_public`).
fn proxy_hosts() -> Vec<String> {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .filter_map(|k| std::env::var(k).ok())
    .filter_map(|v| {
        let v = if v.contains("://") {
            v
        } else {
            format!("http://{v}")
        };
        Url::parse(&v)
            .ok()?
            .host_str()
            .map(|h| h.to_ascii_lowercase())
    })
    .collect()
}

/// Resolves names for connections, keeping only public addresses.
struct PublicOnly {
    proxies: Vec<String>,
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let is_proxy = self.proxies.contains(&host);
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_proxy || ip_is_public(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} doesn't lead to a public internet address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// With a proxy, the proxy looks names up, not this computer — so check the
/// site's name here too: refused if it leads to a local address. (Some
/// networks can only look names up through the proxy; a failed lookup here
/// is left to the proxy and the list of allowed sites.)
fn check_resolves_public(url: &Url) -> Result<(), NetError> {
    use std::net::ToSocketAddrs;
    let host = url.host_str().unwrap_or("");
    let port = url.port_or_known_default().unwrap_or(443);
    if let Ok(addrs) = (host, port).to_socket_addrs() {
        if addrs.into_iter().any(|a| !ip_is_public(a.ip())) {
            return Err(NetError::HostNotAllowed(host.to_string()));
        }
    }
    Ok(())
}

/// May a request (or a redirect) go to this URL?
fn url_ok(url: &Url, proxied: bool) -> Result<(), NetError> {
    if !host_allowed(url) {
        return Err(NetError::HostNotAllowed(
            url.host_str().unwrap_or("?").to_string(),
        ));
    }
    if proxied {
        check_resolves_public(url)?;
    }
    Ok(())
}

/// Was the declared size already over the cap?
fn declared_too_big(len: Option<u64>, max: usize) -> bool {
    len.is_some_and(|l| l > max as u64)
}

/// Read a body into memory, stopping as soon as it passes `max` bytes
/// (whatever the server said its size was).
async fn read_capped<S, E>(mut stream: S, max: usize) -> Result<Vec<u8>, NetError>
where
    S: futures::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: Into<NetError>,
{
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(Into::into)?;
        if body.len() + chunk.len() > max {
            return Err(NetError::TooLarge(max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl From<reqwest::Error> for NetError {
    fn from(e: reqwest::Error) -> Self {
        transport(e)
    }
}

#[derive(Clone)]
pub struct SafeClient {
    client: reqwest::Client,
    proxied: bool,
}

impl SafeClient {
    /// `url_ok`, with any name lookup off the async threads.
    async fn url_ok_async(&self, url: &Url) -> Result<(), NetError> {
        let (u, p) = (url.clone(), self.proxied);
        tokio::task::spawn_blocking(move || url_ok(&u, p))
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?
    }

    pub fn new() -> anyhow::Result<Self> {
        let proxies = proxy_hosts();
        let proxied = !proxies.is_empty();
        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else if url_ok(attempt.url(), proxied).is_ok() {
                attempt.follow()
            } else {
                attempt.stop()
            }
        });
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(policy)
            .dns_resolver(std::sync::Arc::new(PublicOnly { proxies }))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(90))
            .user_agent(concat!(
                "RomStacker/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/Obamna1234/RomStacker)"
            ))
            .build()?;
        Ok(Self { client, proxied })
    }

    /// GET a URL and return the body, capped at `max` bytes. Retries transient failures.
    pub async fn get(&self, url: &Url, max: usize) -> Result<Vec<u8>, NetError> {
        self.url_ok_async(url).await?;
        let mut last = NetError::Transport("no attempt".into());
        for attempt in 0..3u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(600 * 2u64.pow(attempt))).await;
            }
            match self.get_once(url, max).await {
                Ok(b) => return Ok(b),
                Err(e @ (NetError::Transport(_) | NetError::Status(500..=599))) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    async fn get_once(&self, url: &Url, max: usize) -> Result<Vec<u8>, NetError> {
        let resp = self
            .client
            .get(url.clone())
            .header("Accept", "*/*")
            .send()
            .await
            .map_err(transport)?;
        url_ok(resp.url(), self.proxied)?;
        let status = resp.status().as_u16();
        match status {
            200 => {}
            404 | 410 => return Err(NetError::NotFound),
            429 => return Err(NetError::RateLimited),
            403 if url.host_str() == Some("api.github.com") => return Err(NetError::RateLimited),
            s => return Err(NetError::Status(s)),
        }
        if declared_too_big(resp.content_length(), max) {
            return Err(NetError::TooLarge(max));
        }
        read_capped(resp.bytes_stream(), max).await
    }
}

impl SafeClient {
    /// Stream a large download straight to disk (never held in memory),
    /// capped at `max` bytes, written to a temporary file and renamed when done.
    pub async fn download_to_file(
        &self,
        url: &Url,
        dest: &std::path::Path,
        max: usize,
        progress: &(dyn Fn(u64, Option<u64>) + Send + Sync),
    ) -> Result<(), NetError> {
        use tokio::io::AsyncWriteExt;
        self.url_ok_async(url).await?;
        let resp = self
            .client
            .get(url.clone())
            .timeout(Duration::from_secs(3600))
            .send()
            .await
            .map_err(transport)?;
        url_ok(resp.url(), self.proxied)?;
        match resp.status().as_u16() {
            200 => {}
            404 | 410 => return Err(NetError::NotFound),
            429 => return Err(NetError::RateLimited),
            s => return Err(NetError::Status(s)),
        }
        let total = resp.content_length();
        if declared_too_big(total, max) {
            return Err(NetError::TooLarge(max));
        }
        let part = dest.with_extension("part");
        let io = |e: std::io::Error| NetError::Transport(e.to_string());
        let mut file = tokio::fs::File::create(&part).await.map_err(io)?;
        let mut done: u64 = 0;
        let mut stream = resp.bytes_stream();
        let result: Result<(), NetError> = async {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(transport)?;
                done += chunk.len() as u64;
                if done as usize > max {
                    return Err(NetError::TooLarge(max));
                }
                file.write_all(&chunk).await.map_err(io)?;
                progress(done, total);
            }
            file.flush().await.map_err(io)?;
            Ok(())
        }
        .await;
        drop(file);
        match result {
            Ok(()) => tokio::fs::rename(&part, dest).await.map_err(io),
            Err(e) => {
                let _ = tokio::fs::remove_file(&part).await;
                Err(e)
            }
        }
    }
}

/// Network errors without the request URL: ScreenScraper URLs carry the
/// app's developer password (and optionally the user's), which must never
/// end up in logs, the UI or a saved report.
fn transport(e: reqwest::Error) -> NetError {
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    NetError::Transport(redact(&msg))
}

/// Remove anything that looks like a credential from a message.
pub fn redact(msg: &str) -> String {
    let mut out = msg.to_string();
    for key in ["devpassword=", "sspassword=", "devid=", "ssid="] {
        let mut from = 0;
        while let Some(rel) = out[from..].find(key) {
            let start = from + rel + key.len();
            let end = out[start..]
                .find(['&', ' ', ')', '"', '\''])
                .map(|e| start + e)
                .unwrap_or(out.len());
            out.replace_range(start..end, "[hidden]");
            from = start + "[hidden]".len();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_never_leak() {
        let m = redact("error sending request for url (https://api.screenscraper.fr/api2/x?devid=abc&devpassword=SECRET&ssid=me&sspassword=hunter2)");
        assert!(
            !m.contains("SECRET")
                && !m.contains("hunter2")
                && !m.contains("abc")
                && !m.contains("ssid=me"),
            "{m}"
        );
    }

    #[tokio::test]
    async fn transport_errors_hide_urls() {
        let c = SafeClient::new().unwrap();
        // An allowed host on a port nothing listens on: fails fast, offline.
        let url = Url::parse("https://api.screenscraper.fr:1/api2/x?devpassword=SECRET").unwrap();
        if let Err(e) = c.get_once(&url, 10).await {
            assert!(!e.to_string().contains("SECRET"), "{e}");
        }
    }

    #[test]
    fn local_and_private_addresses_are_never_public() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.9",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
            "2002:c0a8:101::1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::8c52:7003",
        ] {
            assert!(!ip_is_public(ip.parse().unwrap()), "{ip}");
        }
        // NAT64 / 6to4 forms of public addresses (IPv6-only networks) are fine.
        for ip in [
            "1.1.1.1",
            "140.82.112.3",
            "2606:4700::1111",
            "64:ff9b::8c52:7003",
            "2002:8c52:7003::1",
        ] {
            assert!(ip_is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_name_leading_to_this_computer_is_refused() {
        use reqwest::dns::Resolve;
        let r = PublicOnly { proxies: vec![] };
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        assert!(r.resolve(name).await.is_err(), "localhost must not resolve");
        // A proxy named in the settings may be local; only the proxy itself.
        let r = PublicOnly {
            proxies: vec!["localhost".into()],
        };
        assert!(r.resolve("localhost".parse().unwrap()).await.is_ok());
        // With a proxy, the site's own name is checked here too.
        assert!(check_resolves_public(&Url::parse("https://localhost/").unwrap()).is_err());
    }

    #[tokio::test]
    async fn the_real_client_refuses_a_name_that_leads_to_this_computer() {
        // "localhost" is allowed as a site only in this test, so the address
        // check (not the list of sites) is what must stop it.
        TEST_EXTRA_HOST.with(|h| *h.borrow_mut() = Some("localhost".into()));
        let c = SafeClient::new().unwrap();
        let u = Url::parse("https://localhost:9/x").unwrap();
        let direct = c.get_once(&u, 10).await;
        let pre = url_ok(&u, true);
        TEST_EXTRA_HOST.with(|h| *h.borrow_mut() = None);
        // With a proxy set, our own pre-check must refuse it.
        assert!(matches!(pre, Err(NetError::HostNotAllowed(_))), "{pre:?}");
        if !c.proxied {
            match direct {
                Err(NetError::Transport(m)) if m.contains("public internet address") => {}
                other => panic!("must be refused by the address check: {other:?}"),
            }
        }
    }

    #[test]
    fn redirects_to_local_addresses_files_or_other_schemes_are_refused() {
        for u in [
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/",
            "http://raw.githubusercontent.com/a",
            "file:///etc/passwd",
            "ftp://raw.githubusercontent.com/a",
        ] {
            assert!(url_ok(&Url::parse(u).unwrap(), false).is_err(), "{u}");
            assert!(url_ok(&Url::parse(u).unwrap(), true).is_err(), "{u}");
        }
    }

    #[tokio::test]
    async fn an_endless_or_oversized_response_stops_at_the_cap() {
        // Endless: 1 KB chunks forever.
        let endless =
            futures::stream::repeat_with(|| Ok::<_, NetError>(bytes::Bytes::from(vec![0u8; 1024])));
        match read_capped(endless, 64 * 1024).await {
            Err(NetError::TooLarge(_)) => {}
            r => panic!("{r:?}"),
        }
        // A huge declared size is refused before reading anything.
        assert!(declared_too_big(Some(u64::MAX), MAX_IMAGE_BYTES));
        assert!(!declared_too_big(None, MAX_IMAGE_BYTES));
        assert!(!declared_too_big(Some(10), MAX_IMAGE_BYTES));
        // A body just at the cap is fine.
        let ok = futures::stream::iter(vec![Ok::<_, NetError>(bytes::Bytes::from(vec![1u8; 10]))]);
        assert_eq!(read_capped(ok, 10).await.unwrap().len(), 10);
    }

    #[test]
    fn allow_list() {
        assert!(host_allowed(
            &Url::parse("https://raw.githubusercontent.com/a/b").unwrap()
        ));
        assert!(!host_allowed(
            &Url::parse("http://raw.githubusercontent.com/a/b").unwrap()
        ));
        assert!(!host_allowed(
            &Url::parse("https://evil.example.com/a").unwrap()
        ));
        assert!(!host_allowed(
            &Url::parse("https://raw.githubusercontent.com.evil.com/a").unwrap()
        ));
        assert!(host_allowed(
            &Url::parse("https://neoclone.screenscraper.fr/api2/x").unwrap()
        ));
        assert!(!host_allowed(
            &Url::parse("https://evilscreenscraper.fr/x").unwrap()
        ));
    }
}
