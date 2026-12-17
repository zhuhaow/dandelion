//! One independent dial per gateway. Only requests that joined that dial share
//! its result. The next request after a failure can retry immediately.
use super::{session::Session, udp::UdpChannel, GatewayClient, GatewayError, TransportError};
use std::{rc::Rc, sync::Arc};
use tokio::{
    sync::broadcast,
    task::{spawn_local, JoinHandle},
};

pub(super) enum ConnectionState {
    Idle,
    Connecting(ConnectionAttempt),
    Connected {
        session: Rc<Session>,
        udp: Option<Box<UdpChannel>>,
    },
}

type DialResult = Result<Rc<Session>, Arc<TransportError>>;

pub(super) struct ConnectionAttempt {
    task: JoinHandle<()>,
    result: broadcast::Receiver<DialResult>,
}

impl ConnectionAttempt {
    fn start(client: &GatewayClient) -> Self {
        let config = client.config.clone();
        let state = client.state.clone();
        let (tx, result) = broadcast::channel(1);
        let task = spawn_local(async move {
            let result = match config.dial().await {
                Ok((transport, udp)) => {
                    let session = Rc::new(transport);
                    state.replace(ConnectionState::Connected {
                        session: session.clone(),
                        udp: Some(Box::new(udp)),
                    });
                    Ok(session)
                }
                Err(err) => {
                    state.replace(ConnectionState::Idle);
                    Err(Arc::new(err))
                }
            };
            // The state has already advanced, even if every waiter cancelled.
            let _ = tx.send(result);
        });
        Self { task, result }
    }
}

impl Drop for GatewayClient {
    fn drop(&mut self) {
        if let ConnectionState::Connecting(attempt) = &*self.state.borrow() {
            attempt.task.abort();
        }
    }
}

impl GatewayClient {
    pub(super) fn active_session(&self) -> Option<Rc<Session>> {
        match &*self.state.borrow() {
            ConnectionState::Connected { session, udp } => {
                if session.is_closed() || udp.as_ref().is_some_and(|channel| channel.is_closed()) {
                    return None;
                }
                Some(session.clone())
            }
            _ => None,
        }
    }

    pub(super) fn is_current_session(&self, session: &Rc<Session>) -> bool {
        matches!(&*self.state.borrow(), ConnectionState::Connected { session: s, .. } if Rc::ptr_eq(s, session))
    }

    pub(super) fn invalidate_session(&self, session: &Rc<Session>) {
        // A late error from an old connection must not close its replacement.
        if self.is_current_session(session) {
            self.state.replace(ConnectionState::Idle);
            session.close();
        }
    }

    fn join_or_start_dial(&self) -> broadcast::Receiver<DialResult> {
        let mut state = self.state.borrow_mut();
        if let ConnectionState::Connecting(attempt) = &*state {
            // A cancelled or panicked task cannot publish a result.
            if !attempt.result.is_closed() {
                return attempt.result.resubscribe();
            }
        }
        if let ConnectionState::Connected { session, .. } = &*state {
            session.close();
        }
        let attempt = ConnectionAttempt::start(self);
        let result = attempt.result.resubscribe();
        *state = ConnectionState::Connecting(attempt);
        result
    }

    pub(super) async fn ensure_session(&self) -> Result<Rc<Session>, GatewayError> {
        if let Some(session) = self.active_session() {
            return Ok(session);
        }

        let mut result = self.join_or_start_dial();
        let session = result
            .recv()
            .await
            .map_err(|_| TransportError::Closed)?
            .map_err(GatewayError::Connect)?;
        // A waiter can resume after the session has already been replaced.
        self.is_current_session(&session)
            .then_some(session)
            .ok_or(TransportError::Closed.into())
    }
}
