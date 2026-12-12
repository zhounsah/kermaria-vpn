//! A bounded set of TCP sockets sharing one TLS admission configuration.
use crate::{tls_tcp::TlsSession, Error};
use rustls::pki_types::CertificateDer;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const MAX_TLS_LISTENERS: usize = 32;

struct BoundSocket {
    listener: TcpListener,
    wss_data: bool,
}

pub struct TlsListeners {
    sockets: watch::Sender<Arc<Vec<Arc<BoundSocket>>>>,
}

// A socket's configured mode selects exactly one ALPN. Clients cannot
// negotiate WSS on a raw TLS port or fall back from a failed HTTP upgrade.
#[derive(Clone)]
pub(crate) struct AdmissionAcceptors {
    raw: tokio_rustls::TlsAcceptor,
    wss: tokio_rustls::TlsAcceptor,
    raw_alpn: &'static [u8],
}

impl AdmissionAcceptors {
    pub(crate) fn new(mut config: rustls::ServerConfig, raw_alpn: &'static [u8]) -> Self {
        config.alpn_protocols = vec![raw_alpn.to_vec()];
        let raw = tokio_rustls::TlsAcceptor::from(Arc::new(config.clone()));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            raw,
            wss: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            raw_alpn,
        }
    }

    pub(crate) async fn accept(
        &self,
        tcp: TcpStream,
        wss_data: bool,
    ) -> Result<(TlsSession, Option<CertificateDer<'static>>), Error> {
        let (acceptor, expected) = if wss_data {
            (&self.wss, b"http/1.1".as_slice())
        } else {
            (&self.raw, self.raw_alpn)
        };
        let tls = tokio::time::timeout(crate::DEADLINE, acceptor.accept(tcp))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
        let connection = tls.get_ref().1;
        if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || connection.alpn_protocol() != Some(expected)
        {
            return Err(Error::Protocol);
        }
        let client = connection.peer_certificates().and_then(|certs| certs.first()).cloned();
        let stream = tokio_rustls::TlsStream::Server(tls);
        let mut session = if wss_data {
            TlsSession::new(crate::wss_data::upgrade(stream).await?)
        } else {
            TlsSession::new(stream)
        };
        session.wss_data = wss_data;
        Ok((session, client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn adding_socket_wakes_accept_and_preserves_existing_stream() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = first.local_addr().unwrap();
        let listeners = Arc::new(TlsListeners { sockets: watch::Sender::new(Arc::new(vec![Arc::new(BoundSocket { listener: first, wss_data: false })])) });
        let mut existing_client = TcpStream::connect(address).await.unwrap();
        let (mut existing_server, _, wss) = listeners.accept().await.unwrap();
        assert!(!wss);
        let receiver = listeners.clone();
        let waiter = tokio::spawn(async move {
            let (socket, _, wss) = receiver.accept().await.unwrap();
            assert!(wss);
            socket.local_addr().unwrap()
        });
        tokio::task::yield_now().await;
        let fresh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_address = fresh.local_addr().unwrap();
        listeners.add_bound_wss(fresh);
        let _new_client = TcpStream::connect(new_address).await.unwrap();
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(2), waiter).await.unwrap().unwrap(), new_address);
        existing_client.write_all(b"ok").await.unwrap();
        let mut bytes = [0; 2];
        existing_server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok");
    }
}

impl TlsListeners {
    pub(crate) async fn bind(addresses: &[SocketAddr], wss_addresses: &[SocketAddr]) -> Result<Self, Error> {
        if wss_addresses.iter().any(|address| !addresses.contains(address))
            || addresses.first().is_some_and(|primary| wss_addresses.contains(primary))
        {
            return Err(Error::TlsConfiguration);
        }
        if addresses.is_empty() || addresses.len() > MAX_TLS_LISTENERS || addresses.iter().any(|address| address.port() == 0) {
            return Err(Error::TlsConfiguration);
        }
        let mut listeners = Vec::with_capacity(addresses.len());
        for address in addresses {
            let socket = TcpListener::bind(address).await
                .map_err(|error| Error::Bind(format!("tls_tcp {address}: {error}")))?;
            listeners.push(Arc::new(BoundSocket {
                listener: socket,
                wss_data: wss_addresses.contains(address),
            }));
        }
        Ok(Self { sockets: watch::Sender::new(Arc::new(listeners)) })
    }

    pub(crate) fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.sockets.borrow()[0].listener.local_addr().map_err(|_| Error::Transport)
    }

    pub(crate) fn local_addrs(&self) -> Result<Vec<SocketAddr>, Error> {
        self.sockets.borrow().iter().map(|entry| entry.listener.local_addr().map_err(|_| Error::Transport)).collect()
    }

    /// Add an already bound socket after its owner has persisted the revision.
    /// Existing sockets and admitted streams keep their identities.
    pub fn add_bound(&self, listener: TcpListener) {
        self.add_socket(BoundSocket { listener, wss_data: false });
    }

    pub fn add_bound_wss(&self, listener: TcpListener) {
        self.add_socket(BoundSocket { listener, wss_data: true });
    }

    fn add_socket(&self, socket: BoundSocket) {
        self.sockets.send_modify(|sockets| {
            Arc::make_mut(sockets).push(Arc::new(socket));
        });
    }

    pub(crate) async fn accept(&self) -> Result<(TcpStream, SocketAddr, bool), Error> {
        let mut updates = self.sockets.subscribe();
        loop {
            let sockets = updates.borrow_and_update().clone();
            // Dropping the remaining futures is cancellation-safe for the sockets.
            let mut pending: FuturesUnordered<_> = sockets.iter().map(|socket| async move {
                socket.listener.accept().await.map(|(tcp, peer)| (tcp, peer, socket.wss_data))
            }).collect();
            tokio::select! {
                result = pending.next() => return result.ok_or(Error::Transport)?.map_err(|_| Error::Transport),
                result = updates.changed() => result.map_err(|_| Error::Transport)?,
            }
        }
    }
}
