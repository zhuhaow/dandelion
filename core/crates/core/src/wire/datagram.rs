use super::{
    codec::validate_ipv4_packet, WireError, FRAG_HEADER_LEN, FRAG_HEADER_TYPE, MAX_FRAG_COUNT,
    MAX_IP_PACKET_LEN, MIN_DATAGRAM_SIZE, MIN_IPV4_PACKET_LEN,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::time::{Duration, Instant};

/// Default number of concurrent incomplete datagram reassembly slots.
pub const DEFAULT_REASSEMBLY_SLOTS: usize = 64;

/// Default expiry duration for incomplete datagram fragments.
pub const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(1);

/// Output of [`split_datagram`]. The common unfragmented case carries zero extra allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedDatagram {
    Single(Bytes),
    Fragmented(Vec<Bytes>),
}

impl EncodedDatagram {
    /// Returns the number of datagrams produced.
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Fragmented(frags) => frags.len(),
        }
    }

    /// Returns `true` if no datagrams are present.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Iterator returned by [`EncodedDatagram::into_iter`].
pub enum EncodedDatagramIter {
    Single(Option<Bytes>),
    Fragmented(std::vec::IntoIter<Bytes>),
}

impl Iterator for EncodedDatagramIter {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(item) => item.take(),
            Self::Fragmented(iter) => iter.next(),
        }
    }
}

impl IntoIterator for EncodedDatagram {
    type Item = Bytes;
    type IntoIter = EncodedDatagramIter;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Single(pkt) => EncodedDatagramIter::Single(Some(pkt)),
            Self::Fragmented(frags) => EncodedDatagramIter::Fragmented(frags.into_iter()),
        }
    }
}

/// Prepares an IPv4 packet for transmission over QUIC DATAGRAM.
///
/// If `packet.len() <= max_datagram_size`, returns `EncodedDatagram::Single(packet)` without
/// copying or adding any header bytes. Only when the packet exceeds `max_datagram_size` is it
/// split into [`FRAG_HEADER_TYPE`] fragments.
pub fn split_datagram(
    packet: Bytes,
    max_datagram_size: usize,
    next_pkt_id: &mut u16,
) -> Result<EncodedDatagram, WireError> {
    validate_ipv4_packet(&packet)?;
    if max_datagram_size < MIN_DATAGRAM_SIZE {
        return Err(WireError::DatagramLimitTooSmall {
            limit: max_datagram_size,
        });
    }

    if packet.len() <= max_datagram_size {
        return Ok(EncodedDatagram::Single(packet));
    }

    let max_chunk = max_datagram_size - FRAG_HEADER_LEN;
    let frag_cnt = packet.len().div_ceil(max_chunk);
    if frag_cnt > MAX_FRAG_COUNT as usize {
        return Err(WireError::TooManyFragments {
            len: packet.len(),
            frags: frag_cnt,
            max_frags: MAX_FRAG_COUNT,
        });
    }

    let pkt_id = *next_pkt_id;
    *next_pkt_id = next_pkt_id.wrapping_add(1);

    let mut frags = Vec::with_capacity(frag_cnt);
    for (frag_idx, chunk) in packet.chunks(max_chunk).enumerate() {
        let mut buf = BytesMut::with_capacity(FRAG_HEADER_LEN + chunk.len());
        buf.put_u8(FRAG_HEADER_TYPE);
        buf.put_u16(pkt_id);
        buf.put_u8(frag_idx as u8);
        buf.put_u8(frag_cnt as u8);
        buf.put_slice(chunk);
        frags.push(buf.freeze());
    }

    Ok(EncodedDatagram::Fragmented(frags))
}

#[derive(Debug)]
struct ReassemblySlot {
    pkt_id: u16,
    frag_cnt: u8,
    received: u8,
    total_len: usize,
    created_at: Instant,
    chunks: [Option<Bytes>; MAX_FRAG_COUNT as usize],
}

impl ReassemblySlot {
    fn new(pkt_id: u16, frag_cnt: u8, created_at: Instant) -> Self {
        Self {
            pkt_id,
            frag_cnt,
            received: 0,
            total_len: 0,
            created_at,
            chunks: std::array::from_fn(|_| None),
        }
    }
}

/// Bounded-memory reassembler for fragmented QUIC datagrams.
#[derive(Debug)]
pub struct DatagramReassembler {
    max_slots: usize,
    timeout: Duration,
    slots: Vec<ReassemblySlot>,
}

impl Default for DatagramReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_REASSEMBLY_SLOTS, DEFAULT_REASSEMBLY_TIMEOUT)
    }
}

impl DatagramReassembler {
    /// Creates a reassembler holding at most `max_slots` pending packets for up to `timeout`.
    pub fn new(max_slots: usize, timeout: Duration) -> Self {
        Self {
            max_slots: max_slots.max(1),
            timeout,
            slots: Vec::new(),
        }
    }

    /// Number of incomplete packets currently buffered.
    pub fn pending_count(&self) -> usize {
        self.slots.len()
    }

    /// Processes an incoming QUIC datagram using the current monotonic clock.
    pub fn process(&mut self, datagram: Bytes) -> Result<Option<Bytes>, WireError> {
        self.process_at(datagram, Instant::now())
    }

    /// Processes an incoming QUIC datagram at timestamp `now`.
    ///
    /// Complete IPv4 packets (`version == 4`) bypass reassembly with zero copy. IPv6 packets
    /// (`version == 6`) are ignored (`Ok(None)`) in v1. Fragmented packets (`0x01`) are buffered
    /// until all fragments arrive.
    pub fn process_at(
        &mut self,
        datagram: Bytes,
        now: Instant,
    ) -> Result<Option<Bytes>, WireError> {
        if datagram.is_empty() {
            return Err(WireError::EmptyDatagram);
        }

        let version = datagram[0] >> 4;
        if version == 4 {
            validate_ipv4_packet(&datagram)?;
            return Ok(Some(datagram));
        }
        if version == 6 {
            return Ok(None);
        }
        if datagram[0] != FRAG_HEADER_TYPE {
            return Err(WireError::UnsupportedDatagramType(datagram[0]));
        }

        if datagram.len() <= FRAG_HEADER_LEN {
            return Err(WireError::InvalidFragment("fragment payload is empty"));
        }

        let pkt_id = u16::from_be_bytes([datagram[1], datagram[2]]);
        let frag_idx = datagram[3];
        let frag_cnt = datagram[4];

        if !(2..=MAX_FRAG_COUNT).contains(&frag_cnt) {
            return Err(WireError::InvalidFragment(
                "fragment count must be within 2..=8",
            ));
        }
        if frag_idx >= frag_cnt {
            return Err(WireError::InvalidFragment(
                "fragment index must be less than fragment count",
            ));
        }

        self.slots
            .retain(|slot| now.saturating_duration_since(slot.created_at) < self.timeout);

        let slot_idx = match self.slots.iter().position(|slot| slot.pkt_id == pkt_id) {
            Some(idx) => {
                if self.slots[idx].frag_cnt != frag_cnt {
                    self.slots[idx] = ReassemblySlot::new(pkt_id, frag_cnt, now);
                }
                idx
            }
            None => {
                if self.slots.len() >= self.max_slots {
                    if let Some((oldest_idx, _)) = self
                        .slots
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, slot)| slot.created_at)
                    {
                        self.slots.swap_remove(oldest_idx);
                    }
                }
                self.slots.push(ReassemblySlot::new(pkt_id, frag_cnt, now));
                self.slots.len() - 1
            }
        };

        let chunk = datagram.slice(FRAG_HEADER_LEN..);
        let frag_pos = frag_idx as usize;
        if self.slots[slot_idx].chunks[frag_pos].is_none() {
            let new_total = self.slots[slot_idx].total_len.saturating_add(chunk.len());
            if new_total > MAX_IP_PACKET_LEN {
                self.slots.swap_remove(slot_idx);
                return Err(WireError::InvalidIpPacketLength {
                    len: new_total,
                    min: MIN_IPV4_PACKET_LEN,
                    max: MAX_IP_PACKET_LEN,
                });
            }
            self.slots[slot_idx].total_len = new_total;
            self.slots[slot_idx].chunks[frag_pos] = Some(chunk);
            self.slots[slot_idx].received += 1;
        }

        if self.slots[slot_idx].received < frag_cnt {
            return Ok(None);
        }

        let slot = self.slots.swap_remove(slot_idx);
        if slot.total_len < MIN_IPV4_PACKET_LEN {
            return Err(WireError::InvalidIpPacketLength {
                len: slot.total_len,
                min: MIN_IPV4_PACKET_LEN,
                max: MAX_IP_PACKET_LEN,
            });
        }

        let mut assembled = BytesMut::with_capacity(slot.total_len);
        for chunk in slot
            .chunks
            .into_iter()
            .take(slot.frag_cnt as usize)
            .flatten()
        {
            assembled.extend_from_slice(&chunk);
        }
        let packet = assembled.freeze();
        validate_ipv4_packet(&packet)?;
        Ok(Some(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_ipv4_packet(len: usize) -> Bytes {
        let mut buf = vec![0u8; len];
        buf[0] = 0x45;
        let total_len = (len as u16).to_be_bytes();
        buf[2] = total_len[0];
        buf[3] = total_len[1];
        for (i, b) in buf.iter_mut().enumerate().skip(4) {
            *b = (i % 251) as u8;
        }
        Bytes::from(buf)
    }

    #[test]
    fn unfragmented_datagram_is_zero_copy() {
        let pkt = fake_ipv4_packet(1280);
        let original_ptr = pkt.as_ptr();
        let mut next_id = 10;

        let encoded = split_datagram(pkt.clone(), 1280, &mut next_id).unwrap();
        assert_eq!(next_id, 10);
        assert_eq!(encoded.len(), 1);
        let EncodedDatagram::Single(single) = encoded else {
            panic!("expected single datagram");
        };
        assert_eq!(single.as_ptr(), original_ptr);

        let mut reassembler = DatagramReassembler::default();
        let out = reassembler.process(single).unwrap().unwrap();
        assert_eq!(out.as_ptr(), original_ptr);
        assert_eq!(out, pkt);
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn fragmented_datagram_out_of_order_and_duplicate_idempotent() {
        let pkt = fake_ipv4_packet(1280);
        let mut next_id = 0xffff;
        let encoded = split_datagram(pkt.clone(), 600, &mut next_id).unwrap();
        assert_eq!(next_id, 0); // wrapped
        assert_eq!(encoded.len(), 3);

        let frags: Vec<Bytes> = encoded.into_iter().collect();
        assert!(frags
            .iter()
            .all(|f| f.len() <= 600 && f[0] == FRAG_HEADER_TYPE));

        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        // Deliver out of order: 2, duplicate 2, 0, then 1.
        assert_eq!(reassembler.process_at(frags[2].clone(), t0).unwrap(), None);
        assert_eq!(reassembler.pending_count(), 1);

        assert_eq!(reassembler.process_at(frags[2].clone(), t0).unwrap(), None);
        assert_eq!(reassembler.process_at(frags[0].clone(), t0).unwrap(), None);
        let out = reassembler.process_at(frags[1].clone(), t0).unwrap();
        assert_eq!(out, Some(pkt));
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn expires_stale_fragments_and_evicts_oldest_when_full() {
        let mut reassembler = DatagramReassembler::new(2, Duration::from_millis(500));
        let t0 = Instant::now();

        let mut next_id = 1;
        let frags1: Vec<Bytes> = split_datagram(fake_ipv4_packet(200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();
        let frags2: Vec<Bytes> = split_datagram(fake_ipv4_packet(200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();
        let frags3: Vec<Bytes> = split_datagram(fake_ipv4_packet(200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();

        // Fill 2 slots at t0 and t0 + 10ms.
        reassembler.process_at(frags1[0].clone(), t0).unwrap();
        reassembler
            .process_at(frags2[0].clone(), t0 + Duration::from_millis(10))
            .unwrap();
        assert_eq!(reassembler.pending_count(), 2);

        // Inserting pkt 3 at t0 + 20ms evicts oldest (pkt 1).
        reassembler
            .process_at(frags3[0].clone(), t0 + Duration::from_millis(20))
            .unwrap();
        assert_eq!(reassembler.pending_count(), 2);

        // Completing pkt 1 now starts a fresh slot instead of completing.
        assert_eq!(
            reassembler
                .process_at(frags1[1].clone(), t0 + Duration::from_millis(30))
                .unwrap(),
            None
        );

        // Jumping past timeout clears older slots before inserting.
        assert_eq!(
            reassembler
                .process_at(frags2[1].clone(), t0 + Duration::from_secs(2))
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 1);
    }

    #[test]
    fn mismatched_frag_count_resets_slot_and_ignores_ipv6() {
        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        let f1 = Bytes::from_static(&[FRAG_HEADER_TYPE, 0, 7, 0, 2, 0x45, 0, 0, 20, 0]);
        let f2_mismatched = Bytes::from_static(&[FRAG_HEADER_TYPE, 0, 7, 1, 3, 1, 2, 3, 4, 5]);
        assert_eq!(reassembler.process_at(f1, t0).unwrap(), None);
        assert_eq!(reassembler.process_at(f2_mismatched, t0).unwrap(), None);
        assert_eq!(reassembler.pending_count(), 1);

        let ipv6 = Bytes::from(vec![0x60; 40]);
        assert_eq!(reassembler.process_at(ipv6, t0).unwrap(), None);
    }

    #[test]
    fn validates_errors_in_split_and_reassembly() {
        let mut id = 0;
        assert!(matches!(
            split_datagram(fake_ipv4_packet(100), 63, &mut id),
            Err(WireError::DatagramLimitTooSmall { limit: 63 })
        ));
        assert!(matches!(
            split_datagram(fake_ipv4_packet(2000), 100, &mut id),
            Err(WireError::TooManyFragments { .. })
        ));

        let mut reassembler = DatagramReassembler::default();
        assert_eq!(
            reassembler.process(Bytes::new()),
            Err(WireError::EmptyDatagram)
        );
        assert_eq!(
            reassembler.process(Bytes::from_static(&[0x50, 1, 2, 3])),
            Err(WireError::UnsupportedDatagramType(0x50))
        );
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[FRAG_HEADER_TYPE, 0, 1, 0, 2])),
            Err(WireError::InvalidFragment(_))
        ));
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[FRAG_HEADER_TYPE, 0, 1, 2, 2, 0xff])),
            Err(WireError::InvalidFragment(_))
        ));
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[FRAG_HEADER_TYPE, 0, 1, 0, 9, 0xff])),
            Err(WireError::InvalidFragment(_))
        ));
    }

    #[test]
    fn fragment_header_matches_exact_wire_bytes() {
        let pkt = fake_ipv4_packet(150);
        let mut next_id = 0x1234;
        let frags: Vec<Bytes> = split_datagram(pkt.clone(), 100, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();

        assert_eq!(next_id, 0x1235);
        assert_eq!(frags.len(), 2);

        assert_eq!(frags[0].len(), 100);
        assert_eq!(&frags[0][..5], &[0x01, 0x12, 0x34, 0x00, 0x02]);
        assert_eq!(&frags[0][5..], &pkt[..95]);

        assert_eq!(frags[1].len(), 60);
        assert_eq!(&frags[1][..5], &[0x01, 0x12, 0x34, 0x01, 0x02]);
        assert_eq!(&frags[1][5..], &pkt[95..]);
    }

    #[test]
    fn rejects_invalid_reassembled_packets() {
        fn make_frag(pkt_id: u16, idx: u8, cnt: u8, payload: &[u8]) -> Bytes {
            let mut buf = BytesMut::with_capacity(FRAG_HEADER_LEN + payload.len());
            buf.put_u8(FRAG_HEADER_TYPE);
            buf.put_u16(pkt_id);
            buf.put_u8(idx);
            buf.put_u8(cnt);
            buf.put_slice(payload);
            buf.freeze()
        }

        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        let mut p1 = vec![0u8; 10];
        p1[0] = 0x45;
        assert_eq!(
            reassembler.process_at(make_frag(1, 0, 2, &p1), t0).unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(1, 1, 2, &[0u8; 5]), t0),
            Err(WireError::InvalidIpPacketLength {
                len: 15,
                min: MIN_IPV4_PACKET_LEN,
                max: MAX_IP_PACKET_LEN,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        assert_eq!(
            reassembler
                .process_at(make_frag(2, 0, 2, &vec![0x45; 2500]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(2, 1, 2, &vec![0u8; 2000]), t0),
            Err(WireError::InvalidIpPacketLength {
                len: 4500,
                min: MIN_IPV4_PACKET_LEN,
                max: MAX_IP_PACKET_LEN,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        let mut v6_head = vec![0u8; 10];
        v6_head[0] = 0x60;
        assert_eq!(
            reassembler
                .process_at(make_frag(3, 0, 2, &v6_head), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(3, 1, 2, &[0u8; 10]), t0),
            Err(WireError::InvalidIpVersion(6))
        );
        assert_eq!(reassembler.pending_count(), 0);
    }
}
