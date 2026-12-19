//! Country handles survive setup. Downloading never calls the JS router.
mod download;

use crate::resource::{
    download::{Download, Validator},
    Managed, Resource, ResourceManager,
};
use anyhow::{ensure, Context, Result};
use dandelion_client::outbound::{Outbound, OutboundId, Outbounds};
use flate2::read::GzDecoder;
use maxminddb::Reader;
use std::{
    cell::RefCell,
    fs::File,
    io::{self, Read},
    net::IpAddr,
    path::Path,
    rc::Rc,
    time::Duration,
};
use tempfile::NamedTempFile;

const MAX_UNPACKED: u64 = 64 * 1024 * 1024;

#[cfg(windows)]
type CountryReader = Reader<Vec<u8>>;
#[cfg(not(windows))]
type CountryReader = Reader<maxminddb::Mmap>;

#[derive(Clone, Default)]
pub(super) struct Database(Rc<RefCell<Option<CountryReader>>>);

impl Database {
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<String>> {
        let current = self.0.borrow();
        let db = current.as_ref().context("GeoIP unavailable during setup")?;
        Ok(db
            .lookup(ip)?
            .decode_path(&maxminddb::path!["country", "iso_code"])?)
    }
}

pub(super) struct Registration {
    pub database: Database,
    pub source: Source,
}

pub(super) enum Source {
    Local(String),
    Download {
        provider: Provider,
        via: usize,
        interval: Duration,
    },
}

pub(super) enum Provider {
    DbIp,
    MaxMind { account: String, key: String },
}

pub(super) async fn prepare(
    entries: Vec<Registration>,
    cache_dir: Option<&Path>,
    outbounds: &Rc<Outbounds>,
    ids: &[OutboundId],
    resources: &mut ResourceManager,
) -> Result<()> {
    for Registration { database, source } in entries {
        match source {
            Source::Local(path) => {
                let reader = open(Path::new(&path)).context("opening local GeoIP database")?;
                database.0.replace(Some(reader));
            }
            Source::Download {
                provider,
                via,
                interval,
            } => {
                let name = provider.filename();
                let path = cache_dir
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .context("GeoIP downloads require a cache directory")?
                    .join(name);
                let entry = Managed::new(provider, database.0, path, ids[via], interval);
                resources
                    .register(entry, outbounds.clone())
                    .await
                    .with_context(|| format!("preparing {name}"))?;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn open(path: &Path) -> Result<CountryReader> {
    // Keep the file free for replacement while the previous reader is live.
    Ok(Reader::open_readfile(path)?)
}

#[cfg(not(windows))]
fn open(path: &Path) -> Result<CountryReader> {
    // SAFETY: the host must keep local databases immutable while mapped.
    // Managed updates replace directory entries atomically.
    Ok(unsafe { Reader::open_mmap(path)? })
}

impl Provider {
    pub(super) fn filename(&self) -> &'static str {
        match self {
            Self::DbIp => "dbip-country-lite.mmdb",
            Self::MaxMind { .. } => "GeoLite2-Country.mmdb",
        }
    }
}

impl Resource for Provider {
    type Data = CountryReader;

    fn open(&self, path: &Path) -> Result<Self::Data> {
        let reader = open(path)?;
        let expected = match self {
            Self::MaxMind { .. } => "GeoLite2-Country",
            Self::DbIp => "DBIP-Country-Lite",
        };
        ensure!(
            reader.metadata().database_type == expected,
            "expected {expected} database"
        );
        Ok(reader)
    }

    async fn fetch(
        &self,
        outbound: &Outbound,
        dir: &Path,
        previous: Option<&Validator>,
    ) -> Result<Option<Download>> {
        let tls = crate::setup::client_tls()?.into();
        download::fetch(self, outbound, dir, &tls, previous).await
    }

    fn decode(
        &self,
        archive: File,
        mut output: NamedTempFile,
    ) -> Result<(NamedTempFile, Self::Data)> {
        let mut gzip = GzDecoder::new(archive).take(MAX_UNPACKED + 1);
        if matches!(self, Self::MaxMind { .. }) {
            // Copy only the database. Never unpack archive paths or links.
            let mut tar = tar::Archive::new(&mut gzip);
            let name = self.filename();
            let mut found = false;
            for entry in tar.entries()? {
                let mut entry = entry?;
                if entry.header().entry_type().is_file() && entry.path()?.ends_with(name) {
                    io::copy(&mut entry, output.as_file_mut())?;
                    found = true;
                    break;
                }
            }
            ensure!(found, "MaxMind archive is missing {name}");
            // Read through the gzip trailer to check its CRC.
            io::copy(&mut gzip, &mut io::sink())?;
        } else {
            io::copy(&mut gzip, output.as_file_mut())?;
        }
        ensure!(gzip.limit() > 0, "GeoIP database too large");
        let reader = self.open(output.path())?;
        reader.verify()?;
        Ok((output, reader))
    }
}

#[cfg(test)]
mod tests;
