use super::PacketBatch;
use smoltcp::{
    phy::{self, Device, DeviceCapabilities, Medium},
    time::Instant,
};

// A receive token borrows the caller's packet only for poll_ingress_single.
// smoltcp needs a transmit token even when ingress won't generate a reply.
pub(super) struct IpDevice<'a> {
    pub input: Option<&'a [u8]>,
    pub output: &'a mut PacketBatch,
}

impl Device for IpDevice<'_> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.output.mtu();
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        if self.output.is_full() {
            return None;
        }
        Some((Rx(self.input.take()?), Tx(self.output)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (!self.output.is_full()).then_some(Tx(self.output))
    }
}

pub(super) struct Rx<'a>(&'a [u8]);
pub(super) struct Tx<'a>(&'a mut PacketBatch);

impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.0.push_with(len, f)
    }
}
