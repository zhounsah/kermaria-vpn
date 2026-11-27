//! A bounded set of TCP sockets sharing one TLS admission configuration.
use crate::Error;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const MAX_TLS_LISTENERS: usize = 32;

pub struct TlsListeners {
    sockets: watch::Sender<Arc<Vec<Arc<TcpListener>>>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn adding_socket_wakes_accept_and_preserves_existing_stream() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = first.local_addr().unwrap();
        let listeners = Arc::new(TlsListeners { sockets: watch::Sender::new(Arc::new(vec![Arc::new(first)])) });
        let mut existing_client = TcpStream::connect(address).await.unwrap();
        let (mut existing_server, _) = listeners.accept().await.unwrap();
        let receiver = listeners.clone();
        let waiter = tokio::spawn(async move {
            receiver.accept().await.unwrap().0.local_addr().unwrap()
        });
        tokio::task::yield_now().await;
        let fresh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_address = fresh.local_addr().unwrap();
        listeners.add_bound(fresh);
        let _new_client = TcpStream::connect(new_address).await.unwrap();
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(2), waiter).await.unwrap().unwrap(), new_address);
        existing_client.write_all(b"ok").await.unwrap();
        let mut bytes = [0; 2];
        existing_server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok");
    }
}

impl TlsListeners {
    pub(crate) async fn bind(addresses: &[SocketAddr]) -> Result<Self, Error> {
        if addresses.is_empty() || addresses.len() > MAX_TLS_LISTENERS || addresses.iter().any(|address| address.port() == 0) {
            return Err(Error::TlsConfiguration);
        }
        let mut listeners = Vec::with_capacity(addresses.len());
        for address in addresses {
            let socket = TcpListener::bind(address).await
                .map_err(|error| Error::Bind(format!("tls_tcp {address}: {error}")))?;
            listeners.push(Arc::new(socket));
        }
        Ok(Self { sockets: watch::Sender::new(Arc::new(listeners)) })
    }

    pub(crate) fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.sockets.borrow()[0].local_addr().map_err(|_| Error::Transport)
    }

    pub(crate) fn local_addrs(&self) -> Result<Vec<SocketAddr>, Error> {
        self.sockets.borrow().iter().map(|listener| listener.local_addr().map_err(|_| Error::Transport)).collect()
    }

    /// Add an already bound socket after its owner has persisted the revision.
    /// Existing sockets and admitted streams keep their identities.
    pub fn add_bound(&self, socket: TcpListener) {
        self.sockets.send_modify(|sockets| {
            Arc::make_mut(sockets).push(Arc::new(socket));
        });
    }

    pub(crate) async fn accept(&self) -> Result<(TcpStream, SocketAddr), Error> {
        let mut updates = self.sockets.subscribe();
        loop {
            let sockets = updates.borrow_and_update().clone();
            // Dropping the remaining futures is cancellation-safe for the sockets.
            let mut pending: FuturesUnordered<_> = sockets.iter().map(|socket| socket.accept()).collect();
            tokio::select! {
                result = pending.next() => return result.ok_or(Error::Transport)?.map_err(|_| Error::Transport),
                result = updates.changed() => result.map_err(|_| Error::Transport)?,
            }
        }
    }
}
