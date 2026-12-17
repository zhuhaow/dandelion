use std::io;

const ALIGNMENT: usize = 16;

/// Fixed-capacity storage for one TUN packet batch. Packets occupy contiguous
/// 16-byte-aligned slots, with their actual lengths stored separately.
pub struct PacketBatch {
    storage: Box<[u8]>,
    lengths: Box<[u16]>,
    offset: usize,
    stride: usize,
    mtu: usize,
    count: usize,
}

impl PacketBatch {
    /// Allocate once and reuse with [Self::clear]. Use the stack's MTU.
    pub fn new(capacity: usize, mtu: usize) -> io::Result<Self> {
        if capacity == 0 || !(1280..=65535).contains(&mtu) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // A byte allocation only guarantees byte alignment. Leave enough
        // slack to align the first slot regardless of the allocator.
        let stride = mtu.next_multiple_of(ALIGNMENT);
        let size = capacity
            .checked_mul(stride)
            .and_then(|n| n.checked_add(ALIGNMENT - 1))
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut storage = Vec::new();
        storage.try_reserve_exact(size).map_err(io::Error::other)?;
        storage.resize(size, 0);
        let storage = storage.into_boxed_slice();
        let mut lengths = Vec::new();
        lengths
            .try_reserve_exact(capacity)
            .map_err(io::Error::other)?;
        lengths.resize(capacity, 0);
        Ok(Self {
            offset: storage.as_ptr().align_offset(ALIGNMENT),
            storage,
            stride,
            mtu,
            lengths: lengths.into_boxed_slice(),
            count: 0,
        })
    }

    // Interface::new only queries device capabilities.
    pub(super) fn empty_device(mtu: usize) -> Self {
        Self {
            storage: Box::default(),
            offset: 0,
            lengths: Box::default(),
            stride: mtu.next_multiple_of(ALIGNMENT),
            mtu,
            count: 0,
        }
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn is_full(&self) -> bool {
        self.count == self.lengths.len()
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Borrow packets in transmission order, excluding slot padding.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.storage[self.offset..]
            .chunks_exact(self.stride)
            .zip(&self.lengths[..self.count])
            .map(|(slot, &len)| &slot[..usize::from(len)])
    }

    /// Append one complete IP packet from a device.
    pub fn push(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.is_full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if packet.is_empty() || packet.len() > self.mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.push_with(packet.len(), |slot| slot.copy_from_slice(packet));
        Ok(())
    }

    // Callers validate space and length before handing the slot to an encoder.
    pub(super) fn push_with<R>(&mut self, len: usize, encode: impl FnOnce(&mut [u8]) -> R) -> R {
        let start = self.offset + self.count * self.stride;
        let packet = &mut self.storage[start..start + self.mtu];
        // Publish the slot only after the encoder returns successfully.
        let result = encode(&mut packet[..len]);
        self.lengths[self.count] = len as u16;
        self.count += 1;
        result
    }
}
