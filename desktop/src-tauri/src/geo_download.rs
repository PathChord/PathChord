//! One user-initiated download. Never put URLs or signed redirects in errors.
use crate::Result;
use pathchord_policy::geodata::MAX_DATABASE_BYTES;
use reqwest::{Client, StatusCode, Url, header::LOCATION};
use std::{net::IpAddr, time::Duration};

fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..] | [100, 64..=127, ..] | [198, 18..=19, ..] | [192, 0, 0, _]
                )
        }
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(v.segments(), [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..])
        }
    }
}

fn domain(url: &Url) -> Result<&str> {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str().len() > 8192
    {
        return Err("geoUrl");
    }
    url.domain()
        .filter(|name| name.contains('.') && !name.ends_with(".localhost"))
        .ok_or("geoUrl")
}

pub async fn fetch(source: &str) -> Result<Vec<u8>> {
    let url = Url::parse(source).map_err(|_| "geoUrl")?;
    tokio::time::timeout(Duration::from_secs(90), download(url))
        .await
        .map_err(|_| "geoDownload")?
}

async fn download(mut url: Url) -> Result<Vec<u8>> {
    for _ in 0..=5 {
        let name = domain(&url)?;
        let addresses: Vec<_> = tokio::net::lookup_host((name, url.port().unwrap_or(443)))
            .await
            .map_err(|_| "geoDownload")?
            .filter(|addr| public(addr.ip()))
            .collect();
        if addresses.is_empty() {
            return Err("geoUrl");
        }
        // Pin the checked answers for this hop while retaining TLS hostname verification.
        let client = Client::builder()
            .no_proxy()
            .https_only(true)
            .resolve_to_addrs(name, &addresses)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(12))
            .build()
            .map_err(|_| "geoDownload")?;
        let mut response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|_| "geoDownload")?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let next = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or("geoDownload")?;
            url = url.join(next).map_err(|_| "geoUrl")?;
            continue;
        }
        if response.status() != StatusCode::OK {
            return Err("geoDownload");
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_DATABASE_BYTES as u64)
        {
            return Err("geoSize");
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "geoDownload")? {
            if chunk.len() > MAX_DATABASE_BYTES - body.len() {
                return Err("geoSize");
            }
            body.extend_from_slice(&chunk);
        }
        return Ok(body);
    }
    Err("geoDownload")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_each_download_destination() {
        for source in [
            "http://example.com/a",
            "https://user:pass@example.org/a",
            "file:///a",
            "https://127.0.0.1/a",
            "https://localhost/a",
            "https://[::1]/a",
        ] {
            assert_eq!(domain(&Url::parse(source).unwrap()), Err("geoUrl"));
        }
        for source in [
            "https://github.com/user/repo/releases/latest/download/geoip.dat",
            "https://cdn.example.net/data?version=2",
        ] {
            assert!(domain(&Url::parse(source).unwrap()).is_ok());
        }
        for addr in [
            "::1",
            "::ffff:127.0.0.1",
            "169.254.169.254",
            "192.168.0.1",
            "10.0.0.1",
            "fd00::1",
        ] {
            assert!(!public(addr.parse().unwrap()));
        }
        assert!(public("1.1.1.1".parse().unwrap()));
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires public network access to V2Fly GitHub releases"]
fn v2fly_downloads() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for (site, repo, file) in [
                (true, "domain-list-community", "dlc.dat"),
                (false, "geoip", "geoip.dat"),
            ] {
                let url =
                    format!("https://github.com/v2fly/{repo}/releases/latest/download/{file}");
                let data = fetch(&url).await.unwrap();
                crate::profiles::validate_geo(data, site).unwrap();
            }
        });
}
