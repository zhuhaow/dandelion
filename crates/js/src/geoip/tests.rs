use super::*;
use crate::Config;
use dandelion_client::routing::RouteError;
use flate2::{write::GzEncoder, Compression};
use std::{
    fs,
    io::{Seek, Write},
    time::SystemTime,
};
use tempfile::tempdir;

// One 24-bit MMDB node. ::/1 (including IPv4) maps to the supplied country.
// Synthetic data keeps tests independent of licenses, credentials and the network.
fn country_mmdb(maxmind: bool, country: &[u8; 2]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 17, 0, 0, 1];
    bytes.extend([0; 16]);
    bytes.extend(b"\xe1\x47country\xe1\x48iso_code\x42");
    bytes.extend(country);
    bytes.extend(b"\xab\xcd\xefMaxMind.com\xe9");
    bytes.extend(b"\x5bbinary_format_major_version\xa1\x02");
    bytes.extend(b"\x5bbinary_format_minor_version\xa0");
    bytes.extend(b"\x4bbuild_epoch\x08\x02");
    // Deliberately old. The build date does not limit how long a cache is usable.
    bytes.extend(1_600_000_000u64.to_be_bytes());
    if maxmind {
        bytes.extend(b"\x4ddatabase_type\x50GeoLite2-Country");
    } else {
        bytes.extend(b"\x4ddatabase_type\x51DBIP-Country-Lite");
    }
    bytes.extend(b"\x4bdescription\xe1\x42en\x44test");
    bytes.extend(b"\x4aip_version\xa1\x06");
    bytes.extend(b"\x49languages\x01\x04\x42en");
    bytes.extend(b"\x4anode_count\xc1\x01");
    bytes.extend(b"\x4brecord_size\xa1\x18");
    bytes
}

fn archive(bytes: &[u8], maxmind: bool) -> File {
    let mut gzip = GzEncoder::new(tempfile::tempfile().unwrap(), Compression::fast());
    if maxmind {
        let mut tar = tar::Builder::new(&mut gzip);
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        tar.append_data(&mut header, "edition/GeoLite2-Country.mmdb", bytes)
            .unwrap();
        tar.finish().unwrap();
    } else {
        gzip.write_all(bytes).unwrap();
    }
    let mut file = gzip.finish().unwrap();
    file.rewind().unwrap();
    file
}

#[test]
fn validates_both_archives() {
    for provider in [
        Provider::DbIp,
        Provider::MaxMind {
            account: "42".into(),
            key: "dummy".into(),
        },
    ] {
        let maxmind = matches!(provider, Provider::MaxMind { .. });
        let decode =
            |data: &[u8]| provider.decode(archive(data, maxmind), NamedTempFile::new().unwrap());
        let (_, reader) = decode(&country_mmdb(maxmind, b"CN")).unwrap();
        assert_eq!(reader.metadata().ip_version, 6);
        assert!(decode(b"invalid").is_err());
        assert!(decode(&country_mmdb(!maxmind, b"CN")).is_err());
    }
}

#[test]
fn reports_missing_maxmind_database() {
    let provider = Provider::MaxMind {
        account: "42".into(),
        key: "dummy".into(),
    };
    // Two zero blocks form an empty tar archive.
    let empty_tar = archive(&[0; 1024], false);
    let error = provider
        .decode(empty_tar, NamedTempFile::new().unwrap())
        .err()
        .unwrap();
    assert!(error.to_string().contains("missing GeoLite2-Country.mmdb"));
}

#[test]
fn replaces_a_cached_database_while_the_old_reader_is_live() -> Result<()> {
    let dir = tempdir()?;
    let provider = Provider::DbIp;
    let path = dir.path().join(provider.filename());
    fs::write(&path, country_mmdb(false, b"CN"))?;
    let db = Database::default();
    db.0.replace(Some(provider.open(&path)?));
    let (temp, reader) = provider.decode(
        archive(&country_mmdb(false, b"FR"), false),
        NamedTempFile::new_in(dir.path())?,
    )?;
    temp.persist(&path)?;
    let ip = "1.2.3.4".parse()?;
    assert_eq!(db.lookup(ip)?.as_deref(), Some("CN"));
    db.0.replace(Some(reader));
    assert_eq!(db.lookup(ip)?.as_deref(), Some("FR"));
    assert_eq!(fs::read(path)?, country_mmdb(false, b"FR"));
    Ok(())
}

#[tokio::test]
async fn route_uses_prepared_databases_without_dialing_or_invoking_policy_during_setup() {
    let dir = tempdir().unwrap();
    for (name, maxmind) in [
        ("dbip-country-lite.mmdb", false),
        ("GeoLite2-Country.mmdb", true),
    ] {
        fs::write(dir.path().join(name), country_mmdb(maxmind, b"CN")).unwrap();
    }
    let config = Config::load(r#"
        export default ({outbound, geoip, reject}) => {
            const via = outbound.gateway({host:"192.0.2.1", token:"example"})
            const dbip = geoip.country({provider:"db-ip", via})
            const maxmind = geoip.country({provider:"maxmind", via, accountId:"42", licenseKey:"dummy"})
            return {route(ip) {
                const code = dbip.lookup(ip)
                if (code !== maxmind.lookup(ip)) throw Error("inconsistent")
                return code === "CN" ? via : code === undefined ? reject : null
            }}
        }
    "#, None, Some(dir.path())).await.unwrap();
    for ip in ["1.2.3.4", "2001:db8::1", "::ffff:1.2.3.4"] {
        assert!(config.routing.route(ip).await.is_ok());
    }
    assert!(matches!(
        config.routing.route("fd00::1").await,
        Err(RouteError::Rejected)
    ));
    assert!(matches!(
        config.routing.route("domain").await,
        Err(RouteError::Evaluation(_))
    ));
}

#[tokio::test]
async fn local_files_need_no_cache_directory() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("local.mmdb");
    fs::write(&path, country_mmdb(false, b"CN"))?;
    let script = format!(
        r#"export default ({{geoip, reject}}) => {{
        const local = geoip.open({path:?})
        return {{route: ip => local.lookup(ip) === "CN" ? reject : null}}
    }}"#
    );
    let config = Config::load(&script, None, None).await?;
    assert!(matches!(
        config.routing.route("1.2.3.4").await,
        Err(RouteError::Rejected)
    ));
    Ok(())
}

#[tokio::test]
async fn downloads_require_a_host_cache_directory() {
    let script = r#"export default ({geoip, outbound, reject}) => {
        const via = outbound.gateway({host:"192.0.2.1", token:"example"})
        geoip.country({provider:"db-ip", via})
        return {route: () => reject}
    }"#;
    for dir in [None, Some(Path::new(""))] {
        let error = Config::load(script, None, dir).await.err().unwrap();
        assert!(error.to_string().contains("cache directory"));
    }
}

#[tokio::test]
async fn fails_before_startup_on_invalid_registrations_or_early_lookup() {
    let dir = tempdir().unwrap();
    for (call, message) in [
        ("geoip.open('wrong.txt')", "MMDB path"),
        ("geoip.open('bad\\0file.mmdb')", "MMDB path"),
        ("geoip.open('absent.mmdb')", "opening local"),
        ("geoip.open('test.mmdb').lookup('::1')", "during setup"),
        ("geoip.country({provider:'db-ip', via:reject})", "outbound"),
        (
            "geoip.country({provider:'maxmind', accountId:'', licenseKey:'dummy'})",
            "credentials",
        ),
        ("geoip.country({provider:'other'})", "provider"),
        ("geoip.country({provider:'db-ip', via:outbound.gateway({host:'192.0.2.1',token:'token'}),updateInterval:0})", "updateInterval"),
        ("const via=outbound.gateway({host:'192.0.2.1',token:'token'}); for(let i=0;i<2;i++) geoip.country({provider:'db-ip',via})", "reuse"),

    ] {
        let script = format!(
            "export default ({{geoip,reject,outbound}}) => {{ {call}; return {{route: () => reject}} }}"
        );
        let error = Config::load(&script, None, Some(dir.path()))
            .await
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains(message), "{error:#}");
    }
}

#[tokio::test]
async fn failed_update_keeps_old_maxmind_data_but_missing_cache_requires_download() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("GeoLite2-Country.mmdb");
    // Close the handshake immediately to simulate an unreachable gateway.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let script = r#"export default ({outbound, geoip, reject}) => {
        const via = outbound.gateway({host:"127.0.0.1", port:PORT, transport:"h2", token:"example"})
        const db = geoip.country({provider:"maxmind", via, accountId:"42", licenseKey:"dummy"})
        return {route: ip => db.lookup(ip) === "CN" ? via : reject}
    }"#
    .replace("PORT", &listener.local_addr().unwrap().port().to_string());
    let week = Duration::from_secs(7 * 86400);
    fs::write(&path, country_mmdb(true, b"CN")).unwrap();
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(SystemTime::now() - week)
        .unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let config = Config::load(&script, None, Some(dir.path())).await.unwrap();
    // A usable but stale database starts immediately. Only run() dials.
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
    let first_check = async {
        drop(listener.accept().await.unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tokio::select! {
        result = config.resources.run() => panic!("{result:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), first_check) => result.unwrap(),
    }
    assert!(config.routing.route("1.2.3.4").await.is_ok());
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    drop(config.routing);

    fs::remove_file(&path).unwrap();
    let (loaded, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(Config::load(&script, None, Some(dir.path())), async {
            drop(listener.accept().await.unwrap());
        })
    })
    .await
    .unwrap();
    let error = loaded.err().expect("no cache or reachable gateway");
    assert!(!format!("{error:#}").contains("dummy"));
    assert!(!path.exists());
}

// Terminate HTTPS inside a local H2 gateway, including a second stream for
// MaxMind's signed redirect. No public DNS, provider account or CA needed.
mod gateway {
    use super::*;
    use dandelion_client::gateway::{GatewayClient, GatewayConfig, TransportMode};
    use dandelion_core::{
        auth::{ClientAuth, ServerAuth, UserCredential},
        transport::{
            h2::{H2Config, H2Server},
            tls::{build_client_config_with_roots, build_server_config_from_pem},
            BoxFuture, PendingTcpStream, ServerHandler, UdpReceiver, UdpSender,
        },
        wire::{TargetAddr, TcpConnectReq},
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    struct Origin(TlsAcceptor);

    impl ServerHandler for Origin {
        fn handle_tcp(
            &self,
            _: String,
            req: TcpConnectReq,
            pending: PendingTcpStream,
        ) -> BoxFuture<'static, ()> {
            let tls = self.0.clone();
            Box::pin(async move {
                assert_eq!(req.port, 443);
                let mut stream = tls.accept(pending.accept().await.unwrap()).await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await.unwrap());
                }
                let header = String::from_utf8(header).unwrap();
                if req.addr == TargetAddr::Domain("download.maxmind.com".into()) {
                    assert!(header.starts_with(
                        "GET /geoip/databases/GeoLite2-Country/download?suffix=tar.gz HTTP/1.1"
                    ));
                    assert!(!header.contains("if-none-match"));
                    assert!(header.contains("authorization: Basic NDI6ZHVtbXk="));
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://storage.test/archive?sig=abc\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                } else {
                    assert_eq!(req.addr, TargetAddr::Domain("storage.test".into()));
                    assert!(header.starts_with("GET /archive?sig=abc HTTP/1.1"));
                    assert!(!header.to_ascii_lowercase().contains("authorization:"));
                    if header.contains("if-none-match: \"v1\"") {
                        stream
                            .write_all(b"HTTP/1.1 304 Not Modified\r\n\r\n")
                            .await
                            .unwrap();
                    } else {
                        stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\ndata",
                            )
                            .await
                            .unwrap();
                    }
                }
                stream.shutdown().await.unwrap();
            })
        }

        fn handle_udp(
            &self,
            _: String,
            tx: UdpSender,
            mut rx: UdpReceiver,
        ) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                while rx.recv().await.is_some() {}
                drop(tx);
            })
        }
    }

    #[tokio::test]
    async fn maxmind_redirect_uses_same_gateway_without_credentials() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".into(),
            "download.maxmind.com".into(),
            "storage.test".into(),
        ])
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let tls = Arc::new(
            build_server_config_from_pem(
                cert.cert.pem().as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![],
            )
            .unwrap(),
        );
        let client_tls = Arc::new(build_client_config_with_roots(roots, vec![]).unwrap());
        let auth = ServerAuth::new("", [UserCredential::new("test", "token")]).unwrap();
        let server = H2Server::bind(
            ([127, 0, 0, 1], 0).into(),
            tls.clone(),
            auth,
            H2Config::default(),
        )
        .await
        .unwrap();
        let mut config = GatewayConfig::new(
            server.local_addr().unwrap(),
            "localhost".try_into().unwrap(),
            client_tls.clone(),
            ClientAuth::new("", "token").unwrap(),
        );
        config.mode = TransportMode::H2;
        let outbound = Outbound::Gateway(GatewayClient::new(config));
        tokio::spawn(server.serve(Arc::new(Origin(tls.into()))));
        let dir = tempdir().unwrap();
        let provider = Provider::MaxMind {
            account: "42".into(),
            key: "dummy".into(),
        };
        let fetch = async {
            let tls = client_tls.into();
            let first = download::fetch(&provider, &outbound, dir.path(), &tls, None)
                .await?
                .unwrap();
            assert!(download::fetch(
                &provider,
                &outbound,
                dir.path(),
                &tls,
                first.validator.as_ref()
            )
            .await?
            .is_none());
            Ok::<_, anyhow::Error>(first.file)
        };
        let mut result = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::LocalSet::new().run_until(fetch),
        )
        .await
        .unwrap()
        .unwrap();
        let mut data = Vec::new();
        result.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"data");
    }
}
