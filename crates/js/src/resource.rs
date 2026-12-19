//! Managed files use mtime as the last successful check. HTTP validators
//! live only as long as the corresponding in-memory data.
pub(crate) mod download;

use anyhow::{bail, ensure, Context, Result};
use dandelion_client::outbound::{Outbound, OutboundId, Outbounds};
use download::Validator;
use std::{
    cell::RefCell,
    fs::{self, File},
    future::pending,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tempfile::NamedTempFile;
use tokio::{
    task::{JoinSet, LocalSet},
    time::{sleep_until, timeout, Instant},
};
use tracing::{info, warn};

// tempfile can include the entire private cache path in its error message.
fn temp_error(error: std::io::Error) -> anyhow::Error {
    anyhow::anyhow!("creating temporary cache file: {}", error.kind())
}

/// The host runs this beside the inbounds. Dropping the future cancels all
/// periodic work, including local HTTP connections, before the next startup.
#[derive(Default)]
pub struct ResourceManager {
    local: LocalSet,
    tasks: JoinSet<()>,
}

pub(crate) enum Source<R> {
    Local(String),
    Download {
        provider: R,
        via: usize,
        interval: Duration,
    },
}

pub(crate) type Handle<T> = Rc<RefCell<Option<T>>>;

pub(crate) struct Registration<R: Resource> {
    pub current: Handle<R::Data>,
    pub source: Source<R>,
}

impl ResourceManager {
    pub(crate) async fn prepare<R: Resource>(
        &mut self,
        entries: Vec<Registration<R>>,
        cache_dir: Option<&Path>,
        outbounds: &Rc<Outbounds>,
        ids: &[OutboundId],
    ) -> Result<()> {
        for Registration { current, source } in entries {
            match source {
                Source::Local(path) => {
                    let data = tokio::task::spawn_blocking(move || R::open_local(Path::new(&path)))
                        .await??;
                    current.replace(Some(data));
                }
                Source::Download {
                    provider,
                    via,
                    interval,
                } => {
                    let name = provider.filename().to_owned();
                    let path = cache_dir
                        .filter(|dir| !dir.as_os_str().is_empty())
                        .context("resource downloads require a cache directory")?
                        .join(&name);
                    let entry = Managed::new(provider, current, path, ids[via], interval);
                    self.register(entry, outbounds.clone())
                        .await
                        .with_context(|| format!("preparing {name}"))?;
                }
            }
        }
        Ok(())
    }

    pub async fn run(mut self) -> Result<()> {
        if self.tasks.is_empty() {
            return pending().await;
        }
        if let Some(result) = self.local.run_until(self.tasks.join_next()).await {
            result?;
        }
        bail!("resource updater exited unexpectedly")
    }

    pub(crate) async fn register<R: Resource>(
        &mut self,
        mut entry: Managed<R>,
        outbounds: Rc<Outbounds>,
    ) -> Result<()> {
        let next = entry.prepare(&outbounds).await?;
        self.tasks
            .spawn_local_on(entry.run(outbounds, next), &self.local);
        Ok(())
    }
}

pub(crate) trait Resource: Send + Sync + 'static {
    type Data: Send + 'static;

    fn filename(&self) -> &str;
    fn open_local(path: &Path) -> Result<Self::Data>;

    fn open(&self, path: &Path) -> Result<Self::Data> {
        Self::open_local(path)
    }

    async fn fetch(
        &self,
        outbound: &Outbound,
        dir: &Path,
        previous: Option<&Validator>,
    ) -> Result<Option<download::Download>>;

    fn decode(&self, archive: File, temp: NamedTempFile) -> Result<(NamedTempFile, Self::Data)>;
}

pub(crate) struct Managed<R: Resource> {
    source: Arc<R>,
    current: Handle<R::Data>,
    path: PathBuf,
    via: OutboundId,
    interval: Duration,
    validator: Option<Validator>,
}

impl<R: Resource> Managed<R> {
    pub fn new(
        source: R,
        current: Handle<R::Data>,
        path: PathBuf,
        via: OutboundId,
        interval: Duration,
    ) -> Self {
        Self {
            source: Arc::new(source),
            current,
            path,
            via,
            interval,
            validator: None,
        }
    }

    async fn prepare(&mut self, outbounds: &Outbounds) -> Result<Instant> {
        if self.path.try_exists()? {
            let source = self.source.clone();
            let path = self.path.clone();
            match tokio::task::spawn_blocking(move || source.open(&path)).await? {
                Ok(data) => {
                    self.current.replace(Some(data));
                    let age = fs::metadata(&self.path)?
                        .modified()?
                        .elapsed()
                        .unwrap_or(self.interval);
                    return Ok(Instant::now() + self.interval.saturating_sub(age));
                }
                Err(error) => warn!(%error, "invalid resource cache, downloading again"),
            }
        }
        // Cold downloads need a local executor for Gateway and HTTP tasks.
        // Leave the periodic workers idle until the host calls run().
        LocalSet::new().run_until(self.refresh(outbounds)).await?;
        Ok(Instant::now() + self.interval)
    }

    async fn run(mut self, outbounds: Rc<Outbounds>, mut next: Instant) {
        loop {
            sleep_until(next).await;
            let delay = match self.refresh(&outbounds).await {
                Ok(()) => self.interval,
                Err(error) => {
                    let retry = self.interval.min(Duration::from_secs(3600));
                    warn!(resource = ?self.path.file_name(), %error, ?retry, "resource update failed");
                    retry
                }
            };
            next = Instant::now() + delay;
        }
    }

    async fn refresh(&mut self, outbounds: &Outbounds) -> Result<()> {
        let dir = self.path.parent().context("missing cache directory")?;
        fs::create_dir_all(dir)?;
        let outbound = outbounds
            .get(self.via)
            .context("missing resource outbound")?;
        let fetch = self.source.fetch(outbound, dir, self.validator.as_ref());
        let Some(download) = timeout(Duration::from_secs(120), fetch)
            .await
            .context("resource download timed out")??
        else {
            ensure!(self.validator.is_some(), "unexpected HTTP 304");
            if let Err(error) = File::options()
                .write(true)
                .open(&self.path)
                .and_then(|file| file.set_modified(SystemTime::now()))
            {
                self.validator = None;
                return Err(error.into());
            }
            return Ok(());
        };
        let temp = NamedTempFile::new_in(dir).map_err(temp_error)?;
        let source = self.source.clone();
        let (temp, data) =
            tokio::task::spawn_blocking(move || source.decode(download.file, temp)).await??;
        // Only the live task can commit. A cancelled blocking decoder can
        // finish writing its temporary file but cannot publish over a restart.
        temp.persist(&self.path)?;
        self.current.replace(Some(data));
        self.validator = download.validator;
        info!(resource = ?self.path.file_name(), "resource updated");
        Ok(())
    }
}

#[cfg(test)]
mod tests;
