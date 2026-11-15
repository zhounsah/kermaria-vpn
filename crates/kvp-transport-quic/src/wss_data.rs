//! Opt-in data WebSocket. TLS and KVP admission are owned by `tls_tcp`.
use crate::Error;
use base64::Engine;
use futures_util::{Sink, Stream};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{header, Method, StatusCode, Version},
        protocol::WebSocketConfig,
        Message,
    },
    WebSocketStream,
};

pub const DATA_PATH: &str = "/kermaria/data/v1";
pub const SUBPROTOCOL: &str = "kermaria-data-v1";
pub const MAX_MESSAGE: usize = 64 * 1024;
const MAX_HEADERS: usize = 8192;

// Cap all bytes consumed during HTTP parsing, including incomplete headers.
// After upgrade the WebSocket message/frame limits take over.
struct HeaderLimited<S> {
    io: S,
    remaining: Option<usize>,
}
impl<S: AsyncRead + Unpin> AsyncRead for HeaderLimited<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Some(left) = self.remaining else {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        };
        if left == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WSS headers too large",
            )));
        }
        let mut bytes = [0; MAX_HEADERS];
        let size = left.min(buf.remaining()).min(bytes.len());
        let mut limited = ReadBuf::new(&mut bytes[..size]);
        match Pin::new(&mut self.io).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                let n = limited.filled().len();
                buf.put_slice(limited.filled());
                self.remaining = Some(left - n);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderLimited<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[allow(clippy::result_large_err)]
fn headers(request: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    let one = |name: header::HeaderName| -> Option<&str> {
        let mut values = request.headers().get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        Some(value)
    };
    let key_valid = one(header::SEC_WEBSOCKET_KEY).is_some_and(|s| {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .is_ok_and(|v| v.len() == 16)
    });
    let valid = request.method() == Method::GET
        && request.version() == Version::HTTP_11
        && request.uri().scheme().is_none()
        && request.uri().authority().is_none()
        && request
            .uri()
            .path_and_query()
            .is_some_and(|p| p.as_str() == DATA_PATH)
        && one(header::HOST).is_some_and(|s| !s.is_empty() && s.len() <= 255)
        && one(header::UPGRADE).is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
        && one(header::CONNECTION).is_some_and(|s| {
            s.split(',')
                .any(|x| x.trim().eq_ignore_ascii_case("upgrade"))
        })
        && one(header::SEC_WEBSOCKET_VERSION) == Some("13")
        && one(header::SEC_WEBSOCKET_PROTOCOL) == Some(SUBPROTOCOL)
        && !request
            .headers()
            .contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
        && !request.headers().contains_key(header::TRANSFER_ENCODING)
        && !request.headers().contains_key(header::ORIGIN)
        && !request.headers().contains_key(header::COOKIE)
        && !request.headers().contains_key(header::AUTHORIZATION)
        && (!request.headers().contains_key(header::CONTENT_LENGTH)
            || one(header::CONTENT_LENGTH) == Some("0"))
        && key_valid;
    if !valid {
        return Err(tokio_tungstenite::tungstenite::http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some("invalid data WebSocket upgrade".into()))
            .expect("static response"));
    }
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        header::HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(response)
}

fn configuration() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8192)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE + 1024)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
        .accept_unmasked_frames(false)
}
pub(crate) async fn upgrade<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send, Error> {
    let mut socket = tokio::time::timeout(
        crate::DEADLINE,
        tokio_tungstenite::accept_hdr_async_with_config(
            HeaderLimited {
                io,
                remaining: Some(MAX_HEADERS),
            },
            headers,
            Some(configuration()),
        ),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| Error::Protocol)?;
    socket.get_mut().remaining = None;
    Ok(ByteStream {
        socket,
        buffered: Vec::new(),
        offset: 0,
        empty: 0,
        failed: false,
        eof: false,
        read_deadline: None,
    })
}

// No pump tasks or unbounded queues. A pending write is flushed before another
// message is accepted, and Tokio split releases its lock whenever a poll waits.
struct ByteStream<S> {
    socket: WebSocketStream<S>,
    buffered: Vec<u8>,
    offset: usize,
    empty: usize,
    failed: bool,
    eof: bool,
    read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid data WebSocket stream")
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(invalid()));
        }
        let mut controls = 0;
        loop {
            if self.eof {
                if self
                    .read_deadline
                    .as_mut()
                    .is_some_and(|t| t.as_mut().poll(cx).is_ready())
                {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "WSS close budget exceeded",
                    )));
                }
                return match Pin::new(&mut self.socket).poll_flush(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(_) => Poll::Ready(Ok(())),
                };
            }
            if self.offset < self.buffered.len() {
                let n = buf.remaining().min(self.buffered.len() - self.offset);
                buf.put_slice(&self.buffered[self.offset..self.offset + n]);
                self.offset += n;
                return Poll::Ready(Ok(()));
            }
            // WSS has a documented 60-second message/idle budget. Control traffic
            // (including the client keepalive) resets it, not partial fragments.
            let deadline = self
                .read_deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(60))));
            if deadline.as_mut().poll(cx).is_ready() {
                self.failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WSS read budget exceeded",
                )));
            }
            match Pin::new(&mut self.socket).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(Message::Binary(data)))) if !data.is_empty() => {
                    self.buffered = data.to_vec();
                    self.offset = 0;
                    self.empty = 0;
                    self.read_deadline = None;
                }
                Poll::Ready(Some(Ok(Message::Binary(_)))) => {
                    self.read_deadline = None;
                    self.empty += 1;
                    if self.empty >= 64 {
                        self.failed = true;
                        return Poll::Ready(Err(invalid()));
                    }
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {
                    self.read_deadline = None;
                    controls += 1;
                    if controls >= 64 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Poll::Ready(None | Some(Ok(Message::Close(_)))) => {
                    self.eof = true;
                    self.read_deadline = Some(Box::pin(tokio::time::sleep(crate::DEADLINE)));
                }
                Poll::Ready(_) => {
                    self.failed = true;
                    return Poll::Ready(Err(invalid()));
                }
            }
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ByteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(invalid()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.socket).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                self.failed = true;
                return Poll::Ready(Err(invalid()));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut self.socket).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                self.failed = true;
                return Poll::Ready(Err(invalid()));
            }
            Poll::Ready(Ok(())) => {}
        }
        let n = bytes.len().min(MAX_MESSAGE);
        if Pin::new(&mut self.socket)
            .start_send(Message::Binary(bytes[..n].to_vec().into()))
            .is_err()
        {
            self.failed = true;
            return Poll::Ready(Err(invalid()));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid()));
        }
        match Pin::new(&mut self.socket).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => {
                self.failed = true;
                Poll::Ready(Err(invalid()))
            }
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.socket).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(invalid())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn in_memory_backpressure_and_outgoing_message_limit() {
        let (a, b) = tokio::io::duplex(32);
        let socket = WebSocketStream::from_raw_socket(
            a,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            Some(configuration()),
        )
        .await;
        let mut io = ByteStream {
            socket,
            buffered: vec![],
            offset: 0,
            empty: 0,
            failed: false,
            eof: false,
            read_deadline: None,
        };
        let mut write = Box::pin(async {
            io.write_all(&vec![42; MAX_MESSAGE * 2]).await.unwrap();
            io.flush().await.unwrap();
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(10), write.as_mut())
                .await
                .is_err()
        );
        let read = async {
            let mut client = WebSocketStream::from_raw_socket(
                b,
                tokio_tungstenite::tungstenite::protocol::Role::Client,
                None,
            )
            .await;
            for _ in 0..2 {
                let Message::Binary(bytes) = client.next().await.unwrap().unwrap() else {
                    panic!("not binary")
                };
                assert_eq!(bytes.len(), MAX_MESSAGE);
                assert!(bytes.iter().all(|b| *b == 42));
            }
        };
        tokio::time::timeout(crate::DEADLINE, async {
            tokio::join!(write, read);
        })
        .await
        .unwrap();
    }
}
