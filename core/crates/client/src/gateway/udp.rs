use super::{session::Session, ConnectionState, GatewayClient, UdpReply};
use bytes::Bytes;
use dandelion_core::{
    transport::{UdpReceiver, UdpSendError, UdpSender},
    wire::{TargetAddr, UdpMessage},
};
use lru::LruCache;
use std::{collections::HashMap, net::SocketAddr, num::NonZeroUsize, rc::Rc};

// The gateway expires idle sockets independently. Local IDs survive until
// LRU eviction or the end of this gateway session.
const MAX_SESSIONS: usize = 256;

/// A single gateway session's UDP channel, owned by the TUN driver.
/// Reopen on demand after `recv` returns None or `send` returns Closed.
pub struct GatewayUdp<'a> {
    client: &'a GatewayClient,
    session: Rc<Session>,
    channel: Option<Box<UdpChannel>>,
}

pub(super) struct UdpChannel {
    tx: UdpSender,
    rx: UdpReceiver,
    sessions: UdpSessions,
}

impl UdpChannel {
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn new(tx: UdpSender, rx: UdpReceiver) -> Self {
        Self {
            tx,
            rx,
            sessions: UdpSessions::new(),
        }
    }
}

impl<'a> GatewayUdp<'a> {
    pub(super) fn new(
        client: &'a GatewayClient,
        session: Rc<Session>,
        channel: Box<UdpChannel>,
    ) -> Self {
        Self {
            client,
            session,
            channel: Some(channel),
        }
    }

    /// All targets share the local socket's ID. On queue overflow H2 returns
    /// Full and QUIC may discard older queued datagrams.
    pub fn send(
        &mut self,
        local: SocketAddr,
        addr: TargetAddr,
        port: u16,
        payload: Bytes,
    ) -> Result<(), UdpSendError> {
        if !self.client.is_current_session(&self.session) {
            return Err(UdpSendError::Closed);
        }
        let channel = self.channel.as_mut().ok_or(UdpSendError::Closed)?;
        let result = channel.sessions.send(local, |id| {
            channel
                .tx
                .try_send(UdpMessage::new(id, addr, port, payload))
        });
        if result == Err(UdpSendError::Closed) {
            self.close();
        }
        result
    }

    pub async fn recv(&mut self) -> Option<UdpReply> {
        let channel = self.channel.as_mut()?;
        while let Some(msg) = channel.rx.recv().await {
            if let Some(reply) = channel.sessions.reply(msg) {
                return self
                    .client
                    .is_current_session(&self.session)
                    .then_some(reply);
            }
        }
        self.close();
        None
    }

    fn close(&mut self) {
        self.client.invalidate_session(&self.session);
        self.channel = None;
    }
}

impl Drop for GatewayUdp<'_> {
    fn drop(&mut self) {
        if let ConnectionState::Connected { session, udp } = &mut *self.client.state.borrow_mut() {
            if Rc::ptr_eq(session, &self.session) {
                *udp = self.channel.take();
            }
        }
    }
}

struct UdpSessions {
    by_source: LruCache<SocketAddr, u32>,
    by_id: HashMap<u32, SocketAddr>,
    next_id: u32,
}

impl UdpSessions {
    fn new() -> Self {
        Self {
            by_source: LruCache::new(NonZeroUsize::new(MAX_SESSIONS).unwrap()),
            by_id: HashMap::new(),
            next_id: 1,
        }
    }

    fn send(
        &mut self,
        source: SocketAddr,
        send: impl FnOnce(u32) -> Result<(), UdpSendError>,
    ) -> Result<(), UdpSendError> {
        if let Some(&id) = self.by_source.peek(&source) {
            send(id)?;
            self.by_source.promote(&source);
            return Ok(());
        }

        // After u32 wraparound, a long-lived source may still own the next ID.
        while self.by_id.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        let id = self.next_id;
        send(id)?;
        self.next_id = id.wrapping_add(1);
        if let Some((_, old_id)) = self.by_source.push(source, id) {
            self.by_id.remove(&old_id);
        }
        self.by_id.insert(id, source);
        Ok(())
    }

    fn reply(&mut self, msg: UdpMessage) -> Option<UdpReply> {
        let local = *self.by_id.get(&msg.session_id)?;
        self.by_source.promote(&local);
        Some(UdpReply {
            local,
            addr: msg.addr,
            port: msg.port,
            payload: msg.payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dandelion_core::wire::TargetAddr;

    fn local(port: u16) -> SocketAddr {
        ([10, 0, 0, 1], port).into()
    }

    fn reply(id: u32) -> UdpMessage {
        UdpMessage::new(
            id,
            TargetAddr::Domain("a.test".into()),
            53,
            Default::default(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn idle_source_keeps_its_id() {
        let mut sessions = UdpSessions::new();
        sessions.send(local(1), |_| Ok(())).unwrap();
        tokio::time::advance(std::time::Duration::from_secs(3600)).await;
        sessions
            .send(local(1), |id| {
                assert_eq!(id, 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(sessions.reply(reply(1)).unwrap().local, local(1));
    }

    #[test]
    fn wraparound_skips_ids_still_in_use() {
        let mut sessions = UdpSessions::new();
        sessions.send(local(1), |_| Ok(())).unwrap();
        sessions.next_id = u32::MAX;
        for (port, expected) in [(2, u32::MAX), (3, 0), (4, 2)] {
            sessions
                .send(local(port), |id| {
                    assert_eq!(id, expected);
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(sessions.reply(reply(1)).unwrap().local, local(1));
        assert_eq!(sessions.reply(reply(2)).unwrap().local, local(4));
    }

    #[test]
    fn only_successful_sends_evict_the_least_recent_source() {
        let mut sessions = UdpSessions::new();
        for port in 1..=MAX_SESSIONS as u16 {
            sessions.send(local(port), |_| Ok(())).unwrap();
        }
        assert_eq!(
            sessions.send(local(999), |_| Err(UdpSendError::Full)),
            Err(UdpSendError::Full)
        );
        assert!(sessions.reply(reply(1)).is_some());
        sessions.send(local(999), |_| Ok(())).unwrap();
        assert!(sessions.reply(reply(2)).is_none());
        assert_eq!(sessions.by_id.len(), MAX_SESSIONS);
    }
}
