//! Only compare the primary IPv4 and IPv6 paths. A new utun and our own
//! temporary DNS service must not trigger a restart.
use anyhow::{ensure, Context, Result};
use std::{
    ffi::{c_char, c_void},
    net::IpAddr,
    ptr,
};
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        string::CFString,
    },
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext},
    sys::dynamic_store::{SCDynamicStoreCopyMultiple, SCDynamicStoreSetDispatchQueue},
};
use tokio::sync::mpsc;

const GLOBAL: [&str; 2] = ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"];

#[derive(Debug, PartialEq, Eq)]
pub struct Primary {
    pub interface: String,
    service: Option<String>,
    router: Option<String>,
    addresses: Vec<IpAddr>,
}

pub type Network = [Option<Primary>; 2];

fn field(dict: &CFDictionary, key: &str) -> Option<CFType> {
    let key = CFString::new(key);
    let ptr = dict.find(key.as_CFTypeRef())?;
    // SAFETY: SystemConfiguration dictionaries contain CF property list values.
    Some(unsafe { CFType::wrap_under_get_rule(*ptr) })
}

fn string(dict: &CFDictionary, key: &str) -> Option<String> {
    Some(field(dict, key)?.downcast_into::<CFString>()?.to_string())
}

fn addresses(dict: &CFDictionary) -> Vec<IpAddr> {
    let Some(array) = field(dict, "Addresses").and_then(CFType::downcast_into::<CFArray>) else {
        return Vec::new();
    };
    let mut ips: Vec<_> = array
        .iter()
        .filter_map(|ptr| {
            // SAFETY: each value belongs to the live property list array.
            let value = unsafe { CFType::wrap_under_get_rule(*ptr) };
            let addr = value
                .downcast_into::<CFString>()?
                .to_string()
                .parse()
                .ok()?;
            match addr {
                IpAddr::V4(_) => Some(addr),
                IpAddr::V6(v6) if v6.is_unicast_link_local() => None,
                // Ignore rotation of IPv6 privacy addresses on the same /64.
                IpAddr::V6(v6) => Some(IpAddr::V6((v6.to_bits() & (u128::MAX << 64)).into())),
            }
        })
        .collect();
    ips.sort_unstable();
    ips.dedup();
    ips
}

pub struct Source {
    store: SCDynamicStore,
    keys: CFArray<CFString>,
    patterns: CFArray<CFString>,
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(queue: *mut c_void);
}

impl Source {
    pub fn subscribe(tx: mpsc::Sender<()>) -> Result<Self> {
        let store = SCDynamicStoreBuilder::new("Dandelion network monitor")
            .callback_context(SCDynamicStoreCallBackContext {
                info: tx,
                callout: |_, _, tx| {
                    let _ = tx.try_send(());
                },
            })
            .build()
            .context("opening SystemConfiguration for network monitoring")?;
        let keys = CFArray::from_CFTypes(&GLOBAL.map(CFString::new));
        let patterns =
            CFArray::from_CFTypes(&[CFString::new("State:/Network/Interface/[^/]+/IPv[46]")]);
        ensure!(
            store.set_notification_keys(&keys, &patterns),
            "subscribing to network changes failed"
        );

        // SAFETY: a serial dispatch queue prevents overlapping callbacks. The
        // store retains the queue on success and owns the Send callback state.
        unsafe {
            let queue = dispatch_queue_create(c"org.dandelion.network".as_ptr(), ptr::null());
            ensure!(
                !queue.is_null(),
                "creating network notification queue failed"
            );
            let ok = SCDynamicStoreSetDispatchQueue(store.as_concrete_TypeRef(), queue);
            dispatch_release(queue);
            ensure!(ok != 0, "enabling network notifications failed");
        }
        tracing::info!("subscribed to primary network changes via SystemConfiguration");
        Ok(Self {
            store,
            keys,
            patterns,
        })
    }

    pub async fn snapshot(&self) -> Result<Network> {
        // Leave the notification session on its dispatch queue.
        // SAFETY: the session is nullable, both arrays are live, and Copy
        // returns an owned dictionary or null on failure.
        let state = unsafe {
            let raw = SCDynamicStoreCopyMultiple(
                ptr::null(),
                self.keys.as_concrete_TypeRef(),
                self.patterns.as_concrete_TypeRef(),
            );
            ensure!(!raw.is_null(), "reading macOS network state failed");
            CFDictionary::wrap_under_create_rule(raw)
        };
        Ok(GLOBAL.map(|key| {
            let global = field(&state, key)?.downcast_into::<CFDictionary>()?;
            let interface = string(&global, "PrimaryInterface")?;
            let family = key.rsplit('/').next()?;
            let addresses = field(
                &state,
                &format!("State:/Network/Interface/{interface}/{family}"),
            )
            .and_then(|v| v.downcast_into::<CFDictionary>())
            .map(|dict| addresses(&dict))
            .unwrap_or_default();
            Some(Primary {
                interface,
                service: string(&global, "PrimaryService"),
                router: string(&global, "Router"),
                addresses,
            })
        }))
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        // SAFETY: a null queue detaches notifications from this live session.
        unsafe {
            SCDynamicStoreSetDispatchQueue(self.store.as_concrete_TypeRef(), ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_ipv4_addresses_and_ipv6_networks_independent_of_order() {
        let input = [
            "fe80::1",
            "2001:db8::1234",
            "192.0.2.7",
            "2001:db8::4321",
            "2001:db8:1::1",
        ];
        let dict = CFDictionary::from_CFType_pairs(&[(
            CFString::new("Addresses"),
            CFArray::from_CFTypes(&input.map(CFString::new)),
        )]);
        assert_eq!(
            addresses(&dict.into_untyped()),
            ["192.0.2.7", "2001:db8::", "2001:db8:1::"].map(|s| s.parse::<IpAddr>().unwrap())
        );
    }
}
