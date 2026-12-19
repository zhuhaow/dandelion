//! Inline rules and text resources share the same native IP matcher.
use crate::resource::{
    download::{self, Download, Validator},
    Resource,
};
use anyhow::{ensure, Context, Result};
use base64::prelude::*;
use dandelion_client::outbound::Outbound;
use http::Uri;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ring::digest;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
    path::Path,
};
use tempfile::NamedTempFile;

#[derive(Default)]
pub(super) struct Networks {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
}

impl Networks {
    pub fn push(&mut self, text: &str) -> Option<()> {
        let net = if text.contains('/') {
            text.parse::<IpNet>().ok()?
        } else {
            IpNet::from(text.parse::<IpAddr>().ok()?)
        };
        match net {
            IpNet::V4(net) => self.v4.push(net),
            IpNet::V6(net) => self.v6.push(net),
        }
        Some(())
    }

    pub fn finish(mut self) -> Option<Self> {
        if self.v4.is_empty() && self.v6.is_empty() {
            return None;
        }
        self.compact();
        self.v4.shrink_to_fit();
        self.v6.shrink_to_fit();
        Some(self)
    }

    fn compact(&mut self) {
        self.v4 = Ipv4Net::aggregate(&self.v4);
        self.v6 = Ipv6Net::aggregate(&self.v6);
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Aggregation produces ordered, disjoint networks in each family.
        match ip {
            IpAddr::V4(ip) => {
                let end = self.v4.partition_point(|n| n.network() <= ip);
                self.v4[..end].last().is_some_and(|n| n.contains(&ip))
            }
            IpAddr::V6(ip) => {
                let end = self.v6.partition_point(|n| n.network() <= ip);
                self.v6[..end].last().is_some_and(|n| n.contains(&ip))
            }
        }
    }

    fn read(mut input: impl BufRead) -> Result<Self> {
        const BATCH: usize = 65_536;
        let mut compact_at = BATCH;
        let mut nets = Self::default();
        let mut buf = String::new();
        let mut line = 0;
        while input.read_line(&mut buf)? != 0 {
            // Remove a single line ending so blank lines still count in diagnostics.
            let text = buf
                .strip_suffix("\r\n")
                .or_else(|| buf.strip_suffix('\n'))
                .unwrap_or(&buf);
            for row in text.split('\r') {
                line += 1;
                let row = row.split_once('#').map_or(row, |(data, _)| data);
                for item in row.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                    if !item.is_empty() {
                        nets.push(item)
                            .with_context(|| format!("invalid IP or CIDR on line {line}"))?;
                        // Bound duplicate runs, but space out sorts for sparse lists.
                        if nets.v4.len() + nets.v6.len() >= compact_at {
                            nets.compact();
                            compact_at = BATCH.max(2 * (nets.v4.len() + nets.v6.len()));
                        }
                    }
                }
            }
            buf.clear();
        }
        drop(buf);
        nets.finish().context("empty IP list")
    }
}

pub(super) struct Provider {
    url: Uri,
    filename: String,
}

impl Provider {
    pub fn new(url: &str) -> Result<Self> {
        let uri: Uri = url.parse()?;
        ensure!(!url.contains('#'), "unexpected URL fragment");
        download::validate_url(&uri)?;
        // Keep signed URLs and private paths out of cache names and logs.
        let key = digest::digest(&digest::SHA256, url.as_bytes());
        let filename = format!("ip-list-{}.txt", BASE64_URL_SAFE_NO_PAD.encode(key));
        Ok(Self { url: uri, filename })
    }
}

impl Resource for Provider {
    type Data = Networks;

    fn filename(&self) -> &str {
        &self.filename
    }

    fn open_local(path: &Path) -> Result<Networks> {
        let mut input = BufReader::new(File::open(path).context("opening IP list")?);
        // UTF-8 is streamed. Also accept BOM-marked UTF-16 from Windows editors.
        if let Some((encoding, skip)) = encoding_rs::Encoding::for_bom(input.fill_buf()?) {
            input.consume(skip);
            if encoding != encoding_rs::UTF_8 {
                let mut bytes = Vec::new();
                input.read_to_end(&mut bytes)?;
                let text = encoding
                    .decode_without_bom_handling_and_without_replacement(&bytes)
                    .context("invalid UTF-16 IP list")?
                    .into_owned();
                drop(bytes);
                return Networks::read(text.as_bytes());
            }
        }
        Networks::read(input)
    }

    async fn fetch(
        &self,
        outbound: &Outbound,
        dir: &Path,
        previous: Option<&Validator>,
    ) -> Result<Option<Download>> {
        let tls = crate::setup::client_tls()?.into();
        let (url, response) =
            download::get(outbound, &tls, self.url.clone(), None, previous).await?;
        download::save(url, response, dir).await
    }

    fn decode(&self, mut file: File, mut temp: NamedTempFile) -> Result<(NamedTempFile, Networks)> {
        io::copy(&mut file, temp.as_file_mut())?;
        let networks = self.open(temp.path())?;
        Ok((temp, networks))
    }
}

#[cfg(test)]
mod tests;
