use super::{
    UdpMessage, WireError, DATAGRAM_TYPE_FRAGMENT, DATAGRAM_TYPE_SINGLE, FRAG_HEADER_LEN,
    MAX_FRAG_COUNT, MAX_UDP_MESSAGE_BYTES, MIN_DATAGRAM_SIZE, MIN_UDP_HEADER_LEN,
    SINGLE_DATAGRAM_HEADER_LEN,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::time::{Duration, Instant};

/// Default number of concurrent incomplete datagram reassembly slots.
pub const DEFAULT_REASSEMBLY_SLOTS: usize = 64;

/// Default expiry duration for incomplete datagram fragments.
pub const DEFAULT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(1);

/// Output of [`encode_datagram`].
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
            Self::Single(dgram) => EncodedDatagramIter::Single(Some(dgram)),
            Self::Fragmented(frags) => EncodedDatagramIter::Fragmented(frags.into_iter()),
        }
    }
}

/// Encodes a [`UdpMessage`] for transmission over QUIC DATAGRAM.
///
/// If `1 + encoded_len <= max_datagram_size`, emits a single unfragmented datagram prefixed
/// with [`DATAGRAM_TYPE_SINGLE`] (`0x00`). Otherwise splits the encoded message across
/// [`DATAGRAM_TYPE_FRAGMENT`] (`0x01`) fragments.
pub fn encode_datagram(
    message: &UdpMessage,
    max_datagram_size: usize,
    next_pkt_id: &mut u16,
) -> Result<EncodedDatagram, WireError> {
    let encoded_len = message.encoded_len()?;
    if max_datagram_size < MIN_DATAGRAM_SIZE {
        return Err(WireError::DatagramLimitTooSmall {
            limit: max_datagram_size,
        });
    }

    if SINGLE_DATAGRAM_HEADER_LEN + encoded_len <= max_datagram_size {
        let mut buf = BytesMut::with_capacity(SINGLE_DATAGRAM_HEADER_LEN + encoded_len);
        buf.put_u8(DATAGRAM_TYPE_SINGLE);
        message.write_raw(&mut buf);
        return Ok(EncodedDatagram::Single(buf.freeze()));
    }

    let max_chunk = max_datagram_size - FRAG_HEADER_LEN;
    let frag_cnt = encoded_len.div_ceil(max_chunk);
    if frag_cnt > MAX_FRAG_COUNT as usize {
        return Err(WireError::TooManyFragments {
            len: encoded_len,
            frags: frag_cnt,
            max_frags: MAX_FRAG_COUNT,
        });
    }

    let mut encoded = BytesMut::with_capacity(encoded_len);
    message.write_raw(&mut encoded);

    let pkt_id = *next_pkt_id;
    *next_pkt_id = next_pkt_id.wrapping_add(1);

    let mut frags = Vec::with_capacity(frag_cnt);
    for (frag_idx, chunk) in encoded.chunks(max_chunk).enumerate() {
        let mut buf = BytesMut::with_capacity(FRAG_HEADER_LEN + chunk.len());
        buf.put_u8(DATAGRAM_TYPE_FRAGMENT);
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

/// Bounded-memory reassembler for fragmented QUIC UDP proxy datagrams.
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
    /// Creates a reassembler holding at most `max_slots` pending messages for up to `timeout`.
    pub fn new(max_slots: usize, timeout: Duration) -> Self {
        Self {
            max_slots: max_slots.max(1),
            timeout,
            slots: Vec::new(),
        }
    }

    /// Number of incomplete messages currently buffered.
    pub fn pending_count(&self) -> usize {
        self.slots.len()
    }

    /// Processes an incoming QUIC datagram using the current monotonic clock.
    pub fn process(&mut self, datagram: Bytes) -> Result<Option<UdpMessage>, WireError> {
        self.process_at(datagram, Instant::now())
    }

    /// Processes an incoming QUIC datagram at timestamp `now`.
    ///
    /// Single datagrams (`0x00`) decode immediately with zero-copy payload slicing.
    /// Fragmented datagrams (`0x01`) are buffered until all fragments arrive and decoded once complete.
    pub fn process_at(
        &mut self,
        datagram: Bytes,
        now: Instant,
    ) -> Result<Option<UdpMessage>, WireError> {
        if datagram.is_empty() {
            return Err(WireError::EmptyDatagram);
        }

        match datagram[0] {
            DATAGRAM_TYPE_SINGLE => {
                let msg = UdpMessage::decode(datagram.slice(SINGLE_DATAGRAM_HEADER_LEN..))?;
                Ok(Some(msg))
            }
            DATAGRAM_TYPE_FRAGMENT => self.process_fragment(datagram, now),
            other => Err(WireError::UnsupportedDatagramType(other)),
        }
    }

    fn process_fragment(
        &mut self,
        datagram: Bytes,
        now: Instant,
    ) -> Result<Option<UdpMessage>, WireError> {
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
            if new_total > MAX_UDP_MESSAGE_BYTES {
                self.slots.swap_remove(slot_idx);
                return Err(WireError::InvalidUdpFrameLength {
                    len: new_total,
                    min: MIN_UDP_HEADER_LEN,
                    max: MAX_UDP_MESSAGE_BYTES,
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
        if slot.total_len < MIN_UDP_HEADER_LEN {
            return Err(WireError::InvalidUdpFrameLength {
                len: slot.total_len,
                min: MIN_UDP_HEADER_LEN,
                max: MAX_UDP_MESSAGE_BYTES,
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
        let msg = UdpMessage::decode(assembled.freeze())?;
        Ok(Some(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{TargetAddr, MAX_UDP_PAYLOAD_LEN};
    use std::net::Ipv4Addr;

    fn sample_udp_message(session_id: u32, payload_len: usize) -> UdpMessage {
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        UdpMessage::new(
            session_id,
            TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            Bytes::from(payload),
        )
    }

    #[test]
    fn unfragmented_datagram_exact_wire_and_zero_copy() {
        let msg = UdpMessage::new(
            0x0102_0304,
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            Bytes::from_static(b"hello"),
        );
        let encoded_len = msg.encoded_len().unwrap();
        assert_eq!(encoded_len, 16);

        let mut next_id = 10;
        let encoded = encode_datagram(&msg, MIN_DATAGRAM_SIZE, &mut next_id).unwrap();
        assert_eq!(next_id, 10);
        assert_eq!(encoded.len(), 1);
        let EncodedDatagram::Single(single) = encoded else {
            panic!("expected single datagram");
        };
        assert_eq!(
            &single[..],
            &[
                DATAGRAM_TYPE_SINGLE,
                0x01,
                0x02,
                0x03,
                0x04,
                0x01,
                1,
                1,
                1,
                1,
                0,
                53,
                b'h',
                b'e',
                b'l',
                b'l',
                b'o',
            ]
        );

        let payload_ptr = single[12..].as_ptr();
        let mut reassembler = DatagramReassembler::default();
        let decoded = reassembler.process(single).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(decoded.payload.as_ptr(), payload_ptr);
        assert_eq!(reassembler.pending_count(), 0);

        // Exact MIN_DATAGRAM_SIZE boundary fits as Single when 1 + encoded_len == 64.
        let boundary_msg =
            sample_udp_message(42, MIN_DATAGRAM_SIZE - SINGLE_DATAGRAM_HEADER_LEN - 11);
        assert_eq!(boundary_msg.encoded_len().unwrap(), MIN_DATAGRAM_SIZE - 1);
        let boundary = encode_datagram(&boundary_msg, MIN_DATAGRAM_SIZE, &mut next_id).unwrap();
        assert_eq!(next_id, 10);
        assert!(matches!(boundary, EncodedDatagram::Single(ref b) if b.len() == MIN_DATAGRAM_SIZE));
    }

    #[test]
    fn exact_boundary_encoded_len_equal_max_datagram_size_fragments_into_two() {
        let msg = sample_udp_message(42, 1280 - 11);
        let encoded_len = msg.encoded_len().unwrap();
        assert_eq!(encoded_len, 1280);

        let mut next_id = 1;
        let encoded = encode_datagram(&msg, 1280, &mut next_id).unwrap();
        assert_eq!(next_id, 2);
        assert_eq!(encoded.len(), 2);

        let frags: Vec<Bytes> = encoded.into_iter().collect();
        assert!(frags
            .iter()
            .all(|f| f.len() <= 1280 && f[0] == DATAGRAM_TYPE_FRAGMENT));

        let mut reassembler = DatagramReassembler::default();
        assert_eq!(reassembler.process(frags[0].clone()).unwrap(), None);
        assert_eq!(reassembler.process(frags[1].clone()).unwrap(), Some(msg));
    }

    #[test]
    fn fragmented_datagram_out_of_order_and_duplicate_idempotent() {
        let msg = UdpMessage::new(
            99,
            TargetAddr::Domain("quic.example.org".to_owned()),
            443,
            Bytes::from(vec![0x5c; 1280]),
        );
        let mut next_id = 0xffff;
        let encoded = encode_datagram(&msg, 600, &mut next_id).unwrap();
        assert_eq!(next_id, 0);
        assert_eq!(encoded.len(), 3);

        let frags: Vec<Bytes> = encoded.into_iter().collect();
        assert!(frags
            .iter()
            .all(|f| f.len() <= 600 && f[0] == DATAGRAM_TYPE_FRAGMENT));

        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        assert_eq!(reassembler.process_at(frags[2].clone(), t0).unwrap(), None);
        assert_eq!(reassembler.pending_count(), 1);
        assert_eq!(reassembler.process_at(frags[2].clone(), t0).unwrap(), None);
        assert_eq!(reassembler.process_at(frags[0].clone(), t0).unwrap(), None);
        assert_eq!(
            reassembler.process_at(frags[1].clone(), t0).unwrap(),
            Some(msg)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn expires_stale_fragments_and_evicts_oldest_when_full() {
        let mut reassembler = DatagramReassembler::new(2, Duration::from_millis(500));
        let t0 = Instant::now();

        let mut next_id = 1;
        let frags1: Vec<Bytes> = encode_datagram(&sample_udp_message(1, 200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();
        let frags2: Vec<Bytes> = encode_datagram(&sample_udp_message(2, 200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();
        let frags3: Vec<Bytes> = encode_datagram(&sample_udp_message(3, 200), 120, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();

        reassembler.process_at(frags1[0].clone(), t0).unwrap();
        reassembler
            .process_at(frags2[0].clone(), t0 + Duration::from_millis(10))
            .unwrap();
        assert_eq!(reassembler.pending_count(), 2);

        reassembler
            .process_at(frags3[0].clone(), t0 + Duration::from_millis(20))
            .unwrap();
        assert_eq!(reassembler.pending_count(), 2);

        assert_eq!(
            reassembler
                .process_at(frags1[1].clone(), t0 + Duration::from_millis(30))
                .unwrap(),
            None
        );

        assert_eq!(
            reassembler
                .process_at(frags2[1].clone(), t0 + Duration::from_secs(2))
                .unwrap(),
            None
        );
        assert_eq!(reassembler.pending_count(), 1);
    }

    #[test]
    fn mismatched_frag_count_resets_slot() {
        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        let f1 = Bytes::from_static(&[DATAGRAM_TYPE_FRAGMENT, 0, 7, 0, 2, 1, 2, 3, 4, 5]);
        let f2_mismatched =
            Bytes::from_static(&[DATAGRAM_TYPE_FRAGMENT, 0, 7, 1, 3, 1, 2, 3, 4, 5]);
        assert_eq!(reassembler.process_at(f1, t0).unwrap(), None);
        assert_eq!(reassembler.process_at(f2_mismatched, t0).unwrap(), None);
        assert_eq!(reassembler.pending_count(), 1);
    }

    #[test]
    fn validates_errors_in_encode_and_reassembly() {
        let mut id = 0;
        assert!(matches!(
            encode_datagram(&sample_udp_message(1, 100), 63, &mut id),
            Err(WireError::DatagramLimitTooSmall { limit: 63 })
        ));
        assert!(matches!(
            encode_datagram(&sample_udp_message(1, 2000), 100, &mut id),
            Err(WireError::TooManyFragments { .. })
        ));
        assert!(matches!(
            encode_datagram(
                &sample_udp_message(1, MAX_UDP_PAYLOAD_LEN + 1),
                1200,
                &mut id
            ),
            Err(WireError::UdpPayloadTooLarge { .. })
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
        assert_eq!(
            reassembler.process(Bytes::from_static(&[DATAGRAM_TYPE_SINGLE, 0, 0, 0, 1])),
            Err(WireError::TruncatedUdpMessage)
        );
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[DATAGRAM_TYPE_FRAGMENT, 0, 1, 0, 2])),
            Err(WireError::InvalidFragment(_))
        ));
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[
                DATAGRAM_TYPE_FRAGMENT,
                0,
                1,
                2,
                2,
                0xff
            ])),
            Err(WireError::InvalidFragment(_))
        ));
        assert!(matches!(
            reassembler.process(Bytes::from_static(&[
                DATAGRAM_TYPE_FRAGMENT,
                0,
                1,
                0,
                9,
                0xff
            ])),
            Err(WireError::InvalidFragment(_))
        ));
    }

    #[test]
    fn fragment_header_matches_exact_wire_bytes() {
        let msg = sample_udp_message(0x0a0b_0c0d, 139);
        let mut raw_encoded = BytesMut::new();
        msg.encode(&mut raw_encoded).unwrap();
        assert_eq!(raw_encoded.len(), 150);

        let mut next_id = 0x1234;
        let frags: Vec<Bytes> = encode_datagram(&msg, 100, &mut next_id)
            .unwrap()
            .into_iter()
            .collect();

        assert_eq!(next_id, 0x1235);
        assert_eq!(frags.len(), 2);

        assert_eq!(frags[0].len(), 100);
        assert_eq!(&frags[0][..5], &[0x01, 0x12, 0x34, 0x00, 0x02]);
        assert_eq!(&frags[0][5..], &raw_encoded[..95]);

        assert_eq!(frags[1].len(), 60);
        assert_eq!(&frags[1][..5], &[0x01, 0x12, 0x34, 0x01, 0x02]);
        assert_eq!(&frags[1][5..], &raw_encoded[95..]);
    }

    #[test]
    fn rejects_invalid_reassembled_messages_and_cleans_up_slot() {
        fn make_frag(pkt_id: u16, idx: u8, cnt: u8, payload: &[u8]) -> Bytes {
            let mut buf = BytesMut::with_capacity(FRAG_HEADER_LEN + payload.len());
            buf.put_u8(DATAGRAM_TYPE_FRAGMENT);
            buf.put_u16(pkt_id);
            buf.put_u8(idx);
            buf.put_u8(cnt);
            buf.put_slice(payload);
            buf.freeze()
        }

        let mut reassembler = DatagramReassembler::default();
        let t0 = Instant::now();

        // Reassembled length below MIN_UDP_HEADER_LEN.
        assert_eq!(
            reassembler
                .process_at(make_frag(1, 0, 2, &[0, 0, 0, 1]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(1, 1, 2, &[1, 2, 3, 4]), t0),
            Err(WireError::InvalidUdpFrameLength {
                len: 8,
                min: MIN_UDP_HEADER_LEN,
                max: MAX_UDP_MESSAGE_BYTES,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        // Exceeds MAX_UDP_MESSAGE_BYTES mid-assembly.
        assert_eq!(
            reassembler
                .process_at(make_frag(2, 0, 2, &vec![0x01; 2500]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(2, 1, 2, &vec![0x01; 2000]), t0),
            Err(WireError::InvalidUdpFrameLength {
                len: 4500,
                min: MIN_UDP_HEADER_LEN,
                max: MAX_UDP_MESSAGE_BYTES,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        // IPv4 payload > MAX_UDP_PAYLOAD_LEN even within MAX_UDP_MESSAGE_BYTES.
        let mut oversized_v4 = BytesMut::new();
        oversized_v4.put_u32(1);
        oversized_v4.put_u8(0x01);
        oversized_v4.put_slice(&[8, 8, 8, 8]);
        oversized_v4.put_u16(53);
        oversized_v4.put_bytes(0, MAX_UDP_PAYLOAD_LEN + 1);
        let oversized_raw = oversized_v4.freeze();
        assert_eq!(
            reassembler
                .process_at(make_frag(3, 0, 2, &oversized_raw[..2000]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(3, 1, 2, &oversized_raw[2000..]), t0),
            Err(WireError::UdpPayloadTooLarge {
                len: MAX_UDP_PAYLOAD_LEN + 1,
                max: MAX_UDP_PAYLOAD_LEN,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        // Invalid addr type after reassembly.
        assert_eq!(
            reassembler
                .process_at(make_frag(4, 0, 2, &[0, 0, 0, 1, 0x99]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(4, 1, 2, &[1, 2, 3, 4]), t0),
            Err(WireError::InvalidEnumValue {
                kind: "TargetAddrType",
                value: 0x99,
            })
        );
        assert_eq!(reassembler.pending_count(), 0);

        // Zero port after reassembly.
        assert_eq!(
            reassembler
                .process_at(make_frag(5, 0, 2, &[0, 0, 0, 1, 0x01, 1]), t0)
                .unwrap(),
            None
        );
        assert_eq!(
            reassembler.process_at(make_frag(5, 1, 2, &[2, 3, 4, 0, 0]), t0),
            Err(WireError::InvalidPort)
        );
        assert_eq!(reassembler.pending_count(), 0);
    }
}
