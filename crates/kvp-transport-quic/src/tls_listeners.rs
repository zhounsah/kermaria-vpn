//! A bounded set of TCP sockets sharing one TLS admission configuration.
use crate::Error;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

pub const MAX_TLS_LISTENERS: usize = 32;

pub(crate) struct TlsListeners(Vec<TcpListener>);

impl TlsListeners {
    pub(crate) async fn bind(addresses: &[SocketAddr]) -> Result<Self, Error> {
        if addresses.is_empty() || addresses.len() > MAX_TLS_LISTENERS || addresses.iter().any(|address| address.port() == 0) {
            return Err(Error::TlsConfiguration);
        }
        let mut listeners = Vec::with_capacity(addresses.len());
        for address in addresses {
            listeners.push(TcpListener::bind(address).await
                .map_err(|error| Error::Bind(format!("tls_tcp {address}: {error}")))?);
        }
        Ok(Self(listeners))
    }

    pub(crate) fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.0[0].local_addr().map_err(|_| Error::Transport)
    }

    pub(crate) fn local_addrs(&self) -> Result<Vec<SocketAddr>, Error> {
        self.0.iter().map(|listener| listener.local_addr().map_err(|_| Error::Transport)).collect()
    }

    pub(crate) async fn accept(&self) -> Result<(TcpStream, SocketAddr), Error> {
        if self.0.len() == 1 {
            return self.0[0].accept().await.map_err(|_| Error::Transport);
        }
        // Each Tokio accept future owns its readiness registration. Dropping
        // the remaining futures is cancellation-safe for their sockets.
        let mut pending: FuturesUnordered<_> = self.0.iter().map(TcpListener::accept).collect();
        pending.next().await.ok_or(Error::Transport)?.map_err(|_| Error::Transport)
    }
}
