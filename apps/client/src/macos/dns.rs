//! Temporary DNS service owned by the TUN's SystemConfiguration session.
use anyhow::{ensure, Context, Result};
use dandelion_client::resolver::{apple, ResolveError, ResolverConfig};
use std::net::Ipv4Addr;
use system_configuration::{
    core_foundation::{array::CFArray, base::TCFType, dictionary::CFDictionary, string::CFString},
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder},
    sys::dynamic_store::SCDynamicStoreAddTemporaryValue,
};
use tracing::{info, warn};
use tun_rs::AsyncDevice;

struct Registration {
    store: SCDynamicStore,
    key: CFString,
}

impl Drop for Registration {
    fn drop(&mut self) {
        // A restart can reuse the same utun name before configd notices the
        // old session closing. The temporary key also covers process crashes.
        if self.store.remove(self.key.clone()) {
            info!("removed temporary macOS DNS registration");
        } else {
            warn!("could not remove temporary macOS DNS registration");
        }
    }
}

#[derive(Default)]
pub struct Settings {
    registration: Option<Registration>,
}

impl Settings {
    pub fn snapshot(&self) -> Result<ResolverConfig, ResolveError> {
        let config = apple::snapshot()?;
        info!("using macOS DNS snapshot from libresolv without split DNS");
        Ok(config)
    }

    pub async fn install(&mut self, device: &AsyncDevice, (dns, _): crate::TunDns) -> Result<()> {
        let name = device.name()?;
        let key = CFString::new(&format!("State:/Network/Service/Dandelion-{name}/DNS"));
        let store = SCDynamicStoreBuilder::new("Dandelion TUN DNS")
            .build()
            .context("opening SystemConfiguration for DNS")?;
        let settings = dns_settings(dns);
        // SAFETY: all three objects stay alive through the call. The key is
        // private to this interface and AddTemporaryValue cannot replace a key.
        let added = unsafe {
            SCDynamicStoreAddTemporaryValue(
                store.as_concrete_TypeRef(),
                key.as_concrete_TypeRef(),
                settings.as_CFTypeRef(),
            )
        };
        ensure!(
            added != 0,
            "SystemConfiguration refused the temporary DNS service for {name}"
        );
        self.registration = Some(Registration { store, key });
        info!(%name, %dns, "registered temporary macOS DNS for all domains, more specific resolvers may take precedence");
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        self.registration = None;
    }
}

fn dns_settings(dns: Ipv4Addr) -> CFDictionary {
    CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("ServerAddresses"),
            CFArray::from_CFTypes(&[CFString::new(&dns.to_string())]),
        ),
        // An empty suffix matches all domains, an empty array matches none.
        (
            CFString::new("SupplementalMatchDomains"),
            CFArray::from_CFTypes(&[CFString::new("")]),
        ),
    ])
    .into_untyped()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_one_server_and_a_catch_all_suffix() {
        let settings = dns_settings(Ipv4Addr::new(198, 18, 0, 2));
        for (key, expected) in [
            ("ServerAddresses", "198.18.0.2"),
            ("SupplementalMatchDomains", ""),
        ] {
            let key = CFString::new(key);
            let ptr = settings.find(key.as_CFTypeRef()).unwrap();
            // SAFETY: dns_settings constructs both values as arrays of strings.
            let values = unsafe { CFArray::<CFString>::wrap_under_get_rule(*ptr as _) };
            assert_eq!(values.len(), 1);
            assert_eq!(values.get(0).unwrap().to_string(), expected);
        }
    }
}
