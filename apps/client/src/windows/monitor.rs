//! IP Helper callbacks only wake the shared, debounced desktop monitor.
use anyhow::Result;
use dandelion_client::resolver::windows::{self, Primary};
use std::{ffi::c_void, io, ptr, sync::Arc};
use tokio::sync::mpsc;
use windows_sys::Win32::{
    Foundation::{HANDLE, NO_ERROR},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange, MIB_NOTIFICATION_TYPE,
    },
    Networking::WinSock::AF_UNSPEC,
};

pub type Network = [Option<Primary>; 2];

pub struct Source {
    tx: Arc<mpsc::Sender<()>>,
    handles: [HANDLE; 3],
}

unsafe extern "system" fn changed<T>(
    context: *const c_void,
    _: *const T,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: Source keeps this allocation alive through cancellation. Different
    // notification types can run concurrently, so only share the Sync sender.
    let tx = unsafe { &*context.cast::<mpsc::Sender<()>>() };
    let _ = tx.try_send(());
}

impl Source {
    pub fn subscribe(tx: mpsc::Sender<()>) -> Result<Self> {
        let mut source = Self {
            tx: Arc::new(tx),
            handles: [ptr::null_mut(); 3],
        };
        let context = Arc::as_ptr(&source.tx).cast();
        // Only publish successful registrations to Drop on partial failure.
        fn register(subscribe: impl FnOnce(*mut HANDLE) -> u32) -> io::Result<HANDLE> {
            let mut handle = ptr::null_mut();
            let code = subscribe(&mut handle);
            if code != NO_ERROR {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            Ok(handle)
        }
        // SAFETY: the callback context is stable and each API receives
        // the matching callback and a writable handle slot.
        unsafe {
            source.handles[0] =
                register(|h| NotifyRouteChange2(AF_UNSPEC, Some(changed), context, 0, h))?;
            source.handles[1] = register(|h| {
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(changed), context, 0, h)
            })?;
            source.handles[2] =
                register(|h| NotifyIpInterfaceChange(AF_UNSPEC, Some(changed), context, 0, h))?;
        }
        tracing::info!("subscribed to Windows route, address and interface changes via IP Helper");
        Ok(source)
    }

    pub async fn snapshot(&self) -> Result<Network> {
        Ok(tokio::task::spawn_blocking(windows::snapshot)
            .await??
            .primary)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        for &handle in &self.handles {
            if handle.is_null() {
                continue;
            }
            // SAFETY: we own this subscription. Cancel outside the callback,
            // without holding a lock it needs, and wait for callbacks to finish.
            let code = unsafe { CancelMibChangeNotify2(handle) };
            if code != NO_ERROR {
                // A surviving callback must never see a freed context.
                std::mem::forget(self.tx.clone());
                tracing::warn!(code, "could not cancel Windows network notification");
            }
        }
    }
}
