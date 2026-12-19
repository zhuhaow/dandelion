use super::*;
use crate::Config;
use dandelion_client::routing::RouteError;
use std::{fs, io::Write};
use tempfile::tempdir;

#[test]
fn validates_download_hosts_and_preserves_root_queries() -> Result<()> {
    for (url, path) in [
        ("https://example.org", "/"),
        ("https://example.org?list=a", "/?list=a"),
        ("https://example.org:443/list", "/list"),
        ("https://[::1]/list", "/list"),
    ] {
        let provider = Provider::new(url)?;
        assert_eq!(provider.url.path_and_query().unwrap().to_string(), path);
    }
    for url in [
        "https://.../list",
        "https://example.org:8443/list",
        "https://example.org/list#section",
    ] {
        assert!(Provider::new(url).is_err(), "{url}");
    }
    Ok(())
}

#[test]
fn accepts_common_line_endings_separators_and_encodings() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("list");
    let text = "# local 地址\r\n10.0.0.0/8\t::1  192.0.2.1,192.0.2.2;\r# skip\r2001:db8::/32\n\n\u{2003}127.0.0.1 # here";
    for bytes in [
        text.as_bytes().to_vec(),
        format!("\u{feff}{text}").into_bytes(),
        format!("\u{feff}{text}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
        format!("\u{feff}{text}")
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect(),
    ] {
        fs::write(&path, bytes)?;
        let list = Provider::open_local(&path)?;
        for host in [
            "10.255.255.255",
            "::1",
            "192.0.2.1",
            "192.0.2.2",
            "2001:db8::a",
            "127.0.0.1",
        ] {
            assert!(list.contains(host.parse()?), "{host}");
        }
        assert!(!list.contains("192.0.2.3".parse()?));
        assert!(!list.contains("::2".parse()?));
    }
    Ok(())
}

#[test]
fn rejects_empty_or_malformed_downloads_without_echoing_entries() -> Result<()> {
    let dir = tempdir()?;
    let provider = Provider::new("https://example.org/list")?;
    for bytes in [
        b"".as_slice(),
        b" # no entries\r\n",
        b"10.0.0.1\xff",
        b"\xff\xfe1",
        b"192.0.2.1\r\n# skip\r\rbad-private-value",
    ] {
        let file = dir.path().join("body");
        fs::write(&file, bytes)?;
        let error = provider
            .decode(File::open(file)?, NamedTempFile::new_in(dir.path())?)
            .err()
            .unwrap();
        if bytes.ends_with(b"private-value") {
            assert!(error.to_string().contains("line 4"), "{error:#}");
            assert!(!format!("{error:#}").contains("private-value"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn local_list_supports_large_inputs_without_js_arrays_or_a_cache() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("local.txt");
    let mut file = io::BufWriter::new(File::create(&path)?);
    for n in 0..100_000 {
        writeln!(file, "{}", std::net::Ipv4Addr::from(0x0a000000u32 + n))?;
    }
    file.flush()?;
    let script = format!(
        r#"export default ({{ipList, outbound, dns, reject}}) => {{
        const direct = outbound.direct({{resolver:dns.udp({{servers:["192.0.2.53"]}})}})
        const list = ipList.open({path:?})
        return {{route: host => list.contains(host) ? reject : direct}}
    }}"#
    );
    let config = Config::load(&script, None, None).await?;
    for host in ["10.0.0.0", "10.1.134.159"] {
        assert!(matches!(
            config.routing.route(host).await,
            Err(RouteError::Rejected)
        ));
    }
    assert!(config.routing.route("10.1.134.160").await.is_ok());
    Ok(())
}

#[tokio::test]
async fn distinct_cached_urls_load_without_network_access() -> Result<()> {
    let dir = tempdir()?;
    for (id, text) in [("a", "192.0.2.42"), ("b", "fd00::/8")] {
        let url = format!("https://example.org/secret-list?id={id}");
        let provider = Provider::new(&url)?;
        assert!(!provider.filename().contains("secret-list"));
        fs::write(dir.path().join(provider.filename()), text)?;
    }
    let script = r#"export default ({ipList, outbound, dns, reject}) => {
        const via = outbound.direct({resolver:dns.udp({servers:["192.0.2.53"]})})
        const a = ipList.download({url:"https://example.org/secret-list?id=a", via, updateInterval:60})
        const b = ipList.download({url:"https://example.org/secret-list?id=b", via})
        return {route: host => a.contains(host) !== b.contains(host) ? via : reject}
    }"#;
    let config = Config::load(script, None, Some(dir.path())).await?;
    for host in ["192.0.2.42", "fd00::1"] {
        assert!(config.routing.route(host).await.is_ok());
    }
    for host in ["192.0.2.43", "host.example"] {
        assert!(matches!(
            config.routing.route(host).await,
            Err(RouteError::Rejected)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_registrations_and_early_access() {
    for (call, expected) in [
        ("ipList.open('')", "path"),
        ("ipList.open('missing').contains('::1')", "during setup"),
        ("ipList.download({url:'http://example.org/', via})", "HTTPS"),
        (
            "ipList.download({url:'https://private-value@example.org/', via})",
            "HTTPS",
        ),
        ("ipList.download({url, via:reject})", "outbound"),
        (
            "ipList.download({url, via, updateInterval:0})",
            "updateInterval",
        ),
        ("ipList.download({url, via, extra:true})", "unknown option"),
        (
            "ipList.download({url, via}); ipList.download({url, via})",
            "reuse",
        ),
        ("ipList.download({url, via})", "cache directory"),
    ] {
        let script = format!(
            r#"export default ({{ipList, outbound, reject}}) => {{
            const via = outbound.gateway({{host:"192.0.2.1", token:"example"}})
            const url = "https://example.org/list"
            {call}
            return {{route: () => reject}}
        }}"#
        );
        let err = Config::load(&script, None, None).await.err().expect(call);
        let message = format!("{err:#}");
        assert!(message.contains(expected), "{call}: {message}");
        assert!(!message.contains("private-value"));
    }
}
