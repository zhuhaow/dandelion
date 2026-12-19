//! The CLI owns the Wintun adapter. No default gateways or physical NIC changes.
pub mod dns;
pub mod monitor;

pub use crate::tun::Host;
use anyhow::{ensure, Context, Result};
use dandelion_js::TunConfig;
use std::{
    env, io,
    net::IpAddr,
    ptr,
    rc::Rc,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use tokio::time::{sleep, Instant};
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{GetBestInterfaceEx, GetBestRoute2, MIB_IPFORWARD_ROW2},
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
};

pub async fn create_device(config: &TunConfig) -> Result<Rc<AsyncDevice>> {
    // The process working directory is the script directory. Never search it
    // (or PATH) for a DLL running with administrator privileges.
    let path = env::current_exe()?.with_file_name("wintun.dll");
    ensure!(
        path.is_file(),
        "place the matching wintun.dll beside dandelion.exe"
    );
    let dll = path.to_str().context("invalid Wintun DLL path")?.to_owned();
    let (v4, v6) = config.fake_ip.tun_addresses();
    let (net4, net6) = config.fake_ip.networks();
    let mtu = config.mtu as u16;
    let device = tokio::task::spawn_blocking(move || {
        // Avoid reopening an adapter while Windows is still removing it.
        static NEXT_ID: AtomicU32 = AtomicU32::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        DeviceBuilder::new()
            .wintun_file(dll)
            .name(format!("Dandelion-{}-{id}", std::process::id()))
            .description("Dandelion")
            .mtu(mtu)
            .ipv4(v4, net4.prefix_len(), None)
            .ipv6(v6, net6.prefix_len())
            .build_async()
    })
    .await?
    .context(
        "creating dual-stack Wintun (requires administrator privileges and matching wintun.dll)",
    )?;

    // Address assignment and connected routes can take a moment to become
    // usable. Verify Windows' actual route selection before installing DNS.
    let index = device.if_index()?;
    let (dns4, dns6) = config.fake_ip.dns_addresses();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let check = check_route(index, dns4.into(), net4.prefix_len())
            .and_then(|_| check_route(index, dns6.into(), net6.prefix_len()));
        match check {
            Ok(()) => return Ok(Rc::new(device)),
            Err(e) if Instant::now() >= deadline => {
                return Err(e).context("checking Wintun Fake IP routes")
            }
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

pub async fn close_device(device: Rc<AsyncDevice>) {
    // tun-rs keeps a pending poll_recv on a separate blocking pool. End the
    // session to wake it, then join that read before releasing the adapter.
    // A disabled session cannot start another read. Discard any final packet.
    if let Err(error) = device.enabled(false) {
        tracing::warn!(%error, "could not end Wintun session before closing adapter");
        return;
    }
    let _ = std::future::poll_fn(|cx| device.poll_recv(cx, &mut [])).await;
}

fn check_route(index: u32, ip: IpAddr, prefix: u8) -> Result<()> {
    let mut destination = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            destination.Ipv4.sin_family = AF_INET;
            destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            destination.Ipv6.sin6_family = AF_INET6;
            destination.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    let mut best = 0;
    // SAFETY: the initialized address matches its family and best is writable.
    let status = unsafe { GetBestInterfaceEx(ptr::from_ref(&destination).cast(), &mut best) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    ensure!(
        best == index,
        "Windows routes {ip} via interface {best}, expected Wintun {index}"
    );
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: destination has the matching family. Both output buffers are
    // live and the interface index came from the unrestricted lookup above.
    let status = unsafe {
        GetBestRoute2(
            ptr::null(),
            best,
            ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    ensure!(
        route.InterfaceIndex == index && route.DestinationPrefix.PrefixLength == prefix,
        "expected {ip}/{prefix} via Wintun interface {index}, got interface {} with prefix /{}",
        route.InterfaceIndex,
        route.DestinationPrefix.PrefixLength
    );
    Ok(())
}
