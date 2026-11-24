//! Strict PROXY v2 TCP address metadata. These addresses are untrusted claims,
//! never an identity, TLS input, or admission decision.
use crate::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Read exactly one required header under one deadline, leaving TLS bytes intact.
pub(crate) async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Metadata, Error> {
    tokio::time::timeout(crate::DEADLINE, read_inner(stream))
        .await
        .map_err(|_| Error::Timeout)?
}

async fn read_inner<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Metadata, Error> {
    let mut header = [0u8; 16];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| Error::Protocol)?;
    if header[..12] != SIGNATURE || header[12] != 0x21 {
        return Err(Error::Protocol);
    }
    let size = u16::from_be_bytes([header[14], header[15]]);
    let mut address = [0u8; 36];
    let n = match (header[13], size) {
        (0x11, 12) => 12,
        (0x21, 36) => 36,
        _ => return Err(Error::Protocol),
    };
    stream
        .read_exact(&mut address[..n])
        .await
        .map_err(|_| Error::Protocol)?;
    let (source, destination, offset) = if n == 12 {
        (
            IpAddr::V4(Ipv4Addr::new(
                address[0], address[1], address[2], address[3],
            )),
            IpAddr::V4(Ipv4Addr::new(
                address[4], address[5], address[6], address[7],
            )),
            8,
        )
    } else {
        let mut src = [0; 16];
        src.copy_from_slice(&address[..16]);
        let mut dst = [0; 16];
        dst.copy_from_slice(&address[16..32]);
        (
            IpAddr::V6(Ipv6Addr::from(src)),
            IpAddr::V6(Ipv6Addr::from(dst)),
            32,
        )
    };
    Ok(Metadata {
        source: SocketAddr::new(
            source,
            u16::from_be_bytes([address[offset], address[offset + 1]]),
        ),
        destination: SocketAddr::new(
            destination,
            u16::from_be_bytes([address[offset + 2], address[offset + 3]]),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn header(family: u8, body: &[u8]) -> Vec<u8> {
        let mut h = SIGNATURE.to_vec();
        h.extend_from_slice(&[0x21, family]);
        h.extend_from_slice(&(body.len() as u16).to_be_bytes());
        h.extend_from_slice(body);
        h
    }
    async fn parse(bytes: &[u8]) -> Result<Metadata, Error> {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer.write_all(bytes).await.unwrap();
        drop(writer);
        read(&mut reader).await
    }
    #[tokio::test]
    async fn parses_tcp_v4_v6_and_leaves_following_bytes() {
        let v4 = header(0x11, &[127, 0, 0, 1, 127, 0, 0, 2, 0x04, 0xd2, 0x01, 0xbb]);
        let (mut writer, mut reader) = tokio::io::duplex(128);
        for chunk in v4.chunks(3) {
            writer.write_all(chunk).await.unwrap();
        }
        writer.write_all(b"TLS").await.unwrap();
        let metadata = read(&mut reader).await.unwrap();
        assert_eq!(metadata.source, "127.0.0.1:1234".parse().unwrap());
        assert_eq!(metadata.destination, "127.0.0.2:443".parse().unwrap());
        let mut rest = [0; 3];
        reader.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"TLS");
        let mut body = [0u8; 36];
        body[15] = 1;
        body[31] = 2;
        body[32..].copy_from_slice(&[0, 1, 0, 2]);
        let metadata = parse(&header(0x21, &body)).await.unwrap();
        assert_eq!(metadata.source, "[::1]:1".parse().unwrap());
        assert_eq!(metadata.destination, "[::2]:2".parse().unwrap());
    }
    #[tokio::test]
    async fn rejects_invalid_and_truncated_headers() {
        let valid = header(0x11, &[0; 12]);
        for length in 0..valid.len() {
            assert!(parse(&valid[..length]).await.is_err());
        }
        for (offset, value) in [
            (0, 0),
            (12, 0x20),
            (12, 0x11),
            (12, 0x22),
            (13, 0x12),
            (13, 0x00),
            (13, 0x21),
            (15, 13),
            (14, 255),
        ] {
            let mut bad = valid.clone();
            bad[offset] = value;
            assert!(parse(&bad).await.is_err(), "offset {offset} value {value}");
        }
        assert!(parse(&header(0x11, &[0; 13])).await.is_err()); // TLV rejected
    }
    #[tokio::test]
    async fn stalled_header_times_out() {
        let (_writer, mut reader) = tokio::io::duplex(64);
        assert!(matches!(read(&mut reader).await, Err(Error::Timeout)));
    }
}
