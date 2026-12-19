use super::*;
use dandelion_client::{
    outbound::Direct,
    resolver::{Resolver, ResolverConfig},
};
use std::{
    io::{self, Seek, Write},
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::time::timeout;

#[test]
fn temporary_file_errors_hide_the_cache_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("private-cache");
    let error = NamedTempFile::new_in(missing)
        .map_err(temp_error)
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains(&io::ErrorKind::NotFound.to_string()));
    assert!(!message.contains("private-cache"));
}

struct Text {
    calls: AtomicUsize,
}

impl Resource for Text {
    type Data = String;

    fn filename(&self) -> &str {
        "data"
    }

    fn open_local(path: &Path) -> Result<String> {
        let data = fs::read_to_string(path)?;
        ensure!(!data.is_empty(), "empty resource");
        Ok(data)
    }

    async fn fetch(
        &self,
        _: &Outbound,
        dir: &Path,
        previous: Option<&Validator>,
    ) -> Result<Option<download::Download>> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(previous.is_some(), call != 0);
        let body = match call {
            0 => "first",
            1 => return Ok(None),
            2 => "",
            _ => "replacement",
        };
        let mut file = tempfile::tempfile_in(dir)?;
        file.write_all(body.as_bytes())?;
        file.rewind()?;
        Ok(Some(download::Download {
            file,
            validator: Some(Validator {
                uri: "https://example.org/".parse()?,
                etag: "\"v1\"".parse()?,
            }),
        }))
    }

    fn decode(&self, mut file: File, mut temp: NamedTempFile) -> Result<(NamedTempFile, String)> {
        io::copy(&mut file, &mut temp)?;
        let data = self.open(temp.path())?;
        Ok((temp, data))
    }
}

#[tokio::test(start_paused = true)]
async fn revalidate_then_retry_bad_data_without_replacing_the_active_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut table = Outbounds::new();
    let resolver = Resolver::new(ResolverConfig {
        servers: vec!["192.0.2.1:53".parse().unwrap()],
    })?;
    let via = table.add(Outbound::Direct(Direct {
        resolver: Rc::new(resolver),
    }));
    let source = Text {
        calls: AtomicUsize::new(0),
    };
    let path = dir.path().join("data");
    let current = Rc::new(RefCell::new(None));
    let mut entry = Managed::new(
        source,
        current.clone(),
        path.clone(),
        via,
        Duration::from_secs(7200),
    );
    entry.prepare(&table).await?;
    let old = SystemTime::now() - Duration::from_secs(3600);
    File::options().write(true).open(&path)?.set_modified(old)?;
    entry.refresh(&table).await?;
    let checked = path.metadata()?.modified()?;
    assert!(checked > old);
    let mut manager = ResourceManager::default();
    manager.register(entry, Rc::new(table)).await?;
    let run = manager.run();
    tokio::pin!(run);
    // First scheduled refresh fails validation. The retry is due one hour later.
    assert!(timeout(Duration::from_secs(7300), &mut run).await.is_err());
    assert_eq!(checked, path.metadata()?.modified()?);
    assert_eq!(current.borrow().as_deref(), Some("first"));
    assert_eq!(fs::read_to_string(&path)?, "first");
    assert!(timeout(Duration::from_secs(3600), &mut run).await.is_err());
    assert_eq!(current.borrow().as_deref(), Some("replacement"));
    assert_eq!(fs::read_to_string(&path)?, "replacement");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}
