use std::io;

const ALIGNMENT: usize = 16;

/// A borrowed batch of complete IP packets. The device owns the backing storage.
pub trait PacketView {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the packet at `index`, which must be less than [Self::len].
    fn packet(&self, index: usize) -> &[u8];
}

impl<T: AsRef<[u8]>> PacketView for Vec<T> {
    fn len(&self) -> usize {
        self.len()
    }

    fn packet(&self, index: usize) -> &[u8] {
        self[index].as_ref()
    }
}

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

impl PacketView for PacketBatch {
    fn len(&self) -> usize {
        self.count
    }

    fn packet(&self, index: usize) -> &[u8] {
        let len = self.lengths[..self.count][index] as usize;
        let start = self.offset + index * self.stride;
        &self.storage[start..start + len]
    }
}

/// A pending read. Dropping the slot without committing it leaves the batch unchanged.
pub struct PacketSlot<'a>(&'a mut PacketBatch);

impl PacketSlot<'_> {
    /// Receive directly into this MTU-sized buffer.
    pub fn buffer(&mut self) -> &mut [u8] {
        self.0.next_buffer()
    }

    /// Publish exactly the bytes written by a successful read.
    pub fn commit(self, len: usize) -> io::Result<()> {
        if len == 0 || len > self.0.mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0.publish(len);
        Ok(())
    }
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
        (0..self.count).map(|i| self.packet(i))
    }

    /// Reserve the next free slot, or return `WouldBlock` if the batch is full.
    pub fn next_slot(&mut self) -> io::Result<PacketSlot<'_>> {
        if self.is_full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(PacketSlot(self))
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

    fn next_buffer(&mut self) -> &mut [u8] {
        let start = self.offset + self.count * self.stride;
        &mut self.storage[start..start + self.mtu]
    }

    fn publish(&mut self, len: usize) {
        self.lengths[self.count] = len as u16;
        self.count += 1;
    }

    // Callers validate space and length before handing the slot to an encoder.
    pub(super) fn push_with<R>(&mut self, len: usize, encode: impl FnOnce(&mut [u8]) -> R) -> R {
        let result = encode(&mut self.next_buffer()[..len]);
        self.publish(len);
        result
    }
}
