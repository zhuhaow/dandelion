//! One worker per gateway keeps a slow dial off the TUN packet loop.
//! All workers return datagrams through the same bounded queue.
use crate::{
    gateway::{GatewayUdp, UdpReply},
    ip_stack::UdpDatagram,
    outbound::{Outbound, OutboundId},
    routing::{Router, Routing},
};
use dandelion_core::{
    transport::{UdpSendError, DEFAULT_UDP_QUEUE_CAPACITY},
    wire::TargetAddr,
};
use std::{collections::HashMap, future::pending, io, rc::Rc, sync::Arc};
use tokio::{sync::mpsc, task::JoinSet};

struct Request {
    domain: Arc<str>,
    packet: UdpDatagram,
}

pub(super) struct TunUdp {
    gateways: HashMap<OutboundId, mpsc::Sender<Request>>,
    replies: mpsc::Receiver<(OutboundId, UdpReply)>,
    workers: JoinSet<()>,
}

impl TunUdp {
    pub(super) fn new<R: Router + 'static>(routing: Rc<Routing<R>>) -> Self {
        let (reply_tx, replies) = mpsc::channel(DEFAULT_UDP_QUEUE_CAPACITY);
        let mut gateways = HashMap::new();
        let mut workers = JoinSet::new();
        for id in routing.gateways() {
            let (tx, rx) = mpsc::channel(DEFAULT_UDP_QUEUE_CAPACITY);
            gateways.insert(id, tx);
            workers.spawn_local(run_gateway(routing.clone(), id, rx, reply_tx.clone()));
        }
        Self {
            gateways,
            replies,
            workers,
        }
    }

    /// With no gateways this branch stays dormant. A worker failure must
    /// still reach the caller even when another gateway keeps sending replies.
    pub(super) async fn recv(&mut self) -> io::Result<(OutboundId, UdpReply)> {
        if self.workers.is_empty() {
            return pending().await;
        }
        tokio::select! {
            Some(result) = self.workers.join_next() => {
                result?;
                Err(io::Error::other("UDP gateway worker exited unexpectedly"))
            }
            Some(reply) = self.replies.recv() => Ok(reply),
        }
    }

    pub(super) fn try_recv(&mut self) -> Option<(OutboundId, UdpReply)> {
        self.replies.try_recv().ok()
    }

    pub(super) fn send(&self, id: OutboundId, domain: Arc<str>, packet: UdpDatagram) {
        if let Some(tx) = self.gateways.get(&id) {
            let _ = tx.try_send(Request { domain, packet });
        }
    }
}

async fn run_gateway<R: Router>(
    routing: Rc<Routing<R>>,
    id: OutboundId,
    mut requests: mpsc::Receiver<Request>,
    replies: mpsc::Sender<(OutboundId, UdpReply)>,
) {
    let Some(Outbound::Gateway(gateway)) = routing.outbound(id) else {
        unreachable!()
    };
    while let Some(first) = requests.recv().await {
        let mut udp = match gateway.open_udp().await {
            Ok(udp) => udp,
            Err(err) => {
                tracing::debug!(%err, "UDP gateway dial failed");
                // Datagrams queued during this attempt share its failure.
                while requests.try_recv().is_ok() {}
                continue;
            }
        };
        if send(&mut udp, first) == Err(UdpSendError::Closed) {
            continue;
        }
        loop {
            tokio::select! {
                request = requests.recv() => {
                    let Some(request) = request else { return };
                    if send(&mut udp, request) == Err(UdpSendError::Closed) {
                        break;
                    }
                }
                reply = udp.recv() => {
                    let Some(reply) = reply else { break };
                    match replies.try_send((id, reply)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                        Err(mpsc::error::TrySendError::Full(packet)) => {
                            // Give the driver one chance to drain the queue.
                            // A blocked TUN write must not stall outgoing UDP.
                            tokio::task::yield_now().await;
                            let _ = replies.try_send(packet);
                        }
                    }
                }
            }
        }
    }
}

fn send(udp: &mut GatewayUdp<'_>, request: Request) -> Result<(), UdpSendError> {
    let packet = request.packet;
    udp.send(
        packet.src,
        TargetAddr::Domain(request.domain),
        packet.dst.port(),
        packet.payload.into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unexpected_worker_exit_is_not_device_eof() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (_tx, replies) = mpsc::channel(1);
                let mut udp = TunUdp {
                    gateways: HashMap::new(),
                    replies,
                    workers: JoinSet::new(),
                };
                udp.workers.spawn_local(async {});
                let err = udp.recv().await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::Other);
            })
            .await;
    }
}
