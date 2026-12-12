//! Session de données commune : aucune décision de politique dans le transport.
use crate::{AdmissionBindingV3, AdmissionRequest, Error};
use rustls::pki_types::CertificateDer;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    QuicUdp,
    TlsTcp,
    WssData,
}
impl TransportKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuicUdp => "quic_udp",
            Self::TlsTcp => "tls_tcp",
            Self::WssData => "wss_data",
        }
    }
}
#[derive(Default)]
pub struct Metrics {
    pub frames_sent: AtomicU64,
    pub frames_received: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
}
impl Metrics {
    pub fn snapshot(&self) -> [u64; 4] {
        [
            self.frames_sent.load(Ordering::Relaxed),
            self.frames_received.load(Ordering::Relaxed),
            self.bytes_sent.load(Ordering::Relaxed),
            self.bytes_received.load(Ordering::Relaxed),
        ]
    }
}
pub struct AuthenticatedSession {
    pub organization_id: String,
    pub hub_id: String,
    pub certificate: CertificateDer<'static>,
    pub admission: AdmissionRequest,
    pub session: Session,
}
impl From<crate::AuthenticatedSession> for AuthenticatedSession {
    fn from(value: crate::AuthenticatedSession) -> Self {
        Self {
            organization_id: value.organization_id,
            hub_id: value.hub_id,
            certificate: value.certificate,
            admission: value.admission,
            session: Session::quic(value.session),
        }
    }
}
pub enum Session {
    Quic(crate::Session, Arc<Metrics>),
    Tls(crate::tls_tcp::TlsSession, Arc<Metrics>),
}
#[derive(Clone)]
pub enum CloseHandle {
    Quic(crate::SessionCloseHandle),
    Tls(tokio::sync::watch::Sender<bool>),
}
impl CloseHandle {
    pub fn close(&self) {
        match self {
            Self::Quic(q) => q.close(),
            Self::Tls(tx) => {
                tx.send_replace(true);
            }
        }
    }
}
pub enum Sender {
    Quic(crate::FrameSender, Arc<Metrics>),
    Tls(
        tokio::io::WriteHalf<crate::tls_tcp::Stream>,
        tokio::sync::watch::Sender<bool>,
        Arc<Metrics>,
    ),
}
pub enum Receiver {
    Quic(crate::FrameReceiver, Arc<Metrics>),
    Tls(
        tokio::io::ReadHalf<crate::tls_tcp::Stream>,
        tokio::sync::watch::Sender<bool>,
        Arc<Metrics>,
    ),
}
impl Session {
    pub fn quic(session: crate::Session) -> Self {
        Self::Quic(session, Arc::new(Metrics::default()))
    }
    pub fn tls(session: crate::tls_tcp::TlsSession) -> Self {
        Self::Tls(session, Arc::new(Metrics::default()))
    }
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Quic(..) => TransportKind::QuicUdp,
            Self::Tls(t, _) => {
                if t.wss_data {
                    TransportKind::WssData
                } else {
                    TransportKind::TlsTcp
                }
            }
        }
    }
    pub fn metrics(&self) -> Arc<Metrics> {
        match self {
            Self::Quic(_, m) | Self::Tls(_, m) => m.clone(),
        }
    }
    pub fn set_metrics(&mut self, metrics: Arc<Metrics>) {
        match self {
            Self::Quic(_, m) | Self::Tls(_, m) => *m = metrics,
        }
    }
    pub fn close_handle(&self) -> CloseHandle {
        match self {
            Self::Quic(q, _) => CloseHandle::Quic(q.close_handle()),
            Self::Tls(t, _) => CloseHandle::Tls(t.closed.clone()),
        }
    }
    pub fn close(&self) {
        self.close_handle().close()
    }
    pub async fn send_admission(&mut self, accepted: bool) -> Result<(), Error> {
        match self {
            Self::Quic(q, _) => q.send_admission(accepted).await,
            Self::Tls(t, _) => t.write_all(&[u8::from(accepted)]).await,
        }
    }
    pub async fn send_admission_v3(
        &mut self,
        binding: &AdmissionBindingV3<'_>,
    ) -> Result<(), Error> {
        match self {
            Self::Quic(q, _) => q.send_admission_v3(binding).await,
            Self::Tls(t, _) => t.write_all(&crate::encode_admission_v3(binding)?).await,
        }
    }
    pub async fn await_admission(&mut self) -> Result<(), Error> {
        match self {
            Self::Quic(q, _) => q.await_admission().await,
            Self::Tls(t, _) => {
                let mut b = [0];
                t.read_exact(&mut b).await?;
                if b == [1] {
                    Ok(())
                } else {
                    Err(Error::Unauthorized)
                }
            }
        }
    }
    pub fn split(self) -> (Sender, Receiver) {
        match self {
            Self::Quic(q, m) => {
                let (s, r) = q.split();
                (Sender::Quic(s, m.clone()), Receiver::Quic(r, m))
            }
            Self::Tls(t, m) => {
                let (r, w) = tokio::io::split(t.stream);
                (
                    Sender::Tls(w, t.closed.clone(), m.clone()),
                    Receiver::Tls(r, t.closed, m),
                )
            }
        }
    }
}
async fn until_closed<T>(
    closed: &tokio::sync::watch::Sender<bool>,
    future: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let mut rx = closed.subscribe();
    if *rx.borrow() {
        return Err(Error::Transport);
    }
    tokio::select! { biased; _=rx.changed()=>Err(Error::Transport),result=future=>result }
}
impl Sender {
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        if !(14..=1522).contains(&frame.len()) {
            return Err(Error::FrameSize);
        }
        let (result, m) = match self {
            Self::Quic(q, m) => (q.send_frame(frame).await, m),
            Self::Tls(w, closed, m) => {
                let result = until_closed(closed, async {
                    tokio::time::timeout(crate::DEADLINE, async {
                        // Offer both slices in one poll, without a second frame
                        // buffer. A short write may stop inside the header.
                        let length = (frame.len() as u16).to_be_bytes();
                        let mut parts = [
                            std::io::IoSlice::new(&length),
                            std::io::IoSlice::new(frame),
                        ];
                        let mut remaining = &mut parts[..];
                        while !remaining.is_empty() {
                            let n = w.write_vectored(remaining).await?;
                            if n == 0 {
                                return Err(std::io::ErrorKind::WriteZero.into());
                            }
                            std::io::IoSlice::advance_slices(&mut remaining, n);
                        }
                        w.flush().await
                    })
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|_| Error::Transport)
                })
                .await;
                if result.is_err() {
                    closed.send_replace(true);
                }
                (result, m)
            }
        };
        if result.is_ok() {
            m.frames_sent.fetch_add(1, Ordering::Relaxed);
            m.bytes_sent
                .fetch_add(frame.len() as u64, Ordering::Relaxed);
        }
        result
    }
    pub fn close(&self) {
        match self {
            Self::Quic(q, _) => q.close(),
            Self::Tls(_, tx, _) => {
                tx.send_replace(true);
            }
        }
    }
}
impl Receiver {
    pub async fn receive_frame(&mut self) -> Result<Vec<u8>, Error> {
        let (result, m) = match self {
            Self::Quic(q, m) => (q.receive_frame().await, m),
            Self::Tls(r, closed, m) => {
                let result = until_closed(closed, async {
                    // L'attente du premier octet est annulable, sans deadline d'inactivité arbitraire.
                    let mut length = [0; 2];
                    r.read_exact(&mut length[..1])
                        .await
                        .map_err(|_| Error::Transport)?;
                    tokio::time::timeout(crate::DEADLINE, async {
                        r.read_exact(&mut length[1..])
                            .await
                            .map_err(|_| Error::Transport)?;
                        let n = u16::from_be_bytes(length) as usize;
                        if !(14..=1522).contains(&n) {
                            return Err(Error::FrameSize);
                        }
                        let mut frame = vec![0; n];
                        r.read_exact(&mut frame)
                            .await
                            .map_err(|_| Error::Transport)?;
                        Ok(frame)
                    })
                    .await
                    .map_err(|_| Error::Timeout)?
                })
                .await;
                if result.is_err() {
                    closed.send_replace(true);
                }
                (result, m)
            }
        };
        if let Ok(frame) = &result {
            m.frames_received.fetch_add(1, Ordering::Relaxed);
            m.bytes_received
                .fetch_add(frame.len() as u64, Ordering::Relaxed);
        }
        result
    }
    pub fn close(&self) {
        match self {
            Self::Quic(q, _) => q.close(),
            Self::Tls(_, tx, _) => {
                tx.send_replace(true);
            }
        }
    }
}
