//! LAB_ONLY: format DATAGRAM expérimental, jamais activé par le serveur.
use crate::{Error, Session, DEADLINE, MAX_FRAME, MIN_FRAME};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const MAGIC: &[u8; 4] = b"KVD1";
const HEADER: usize = 16;
const MAX_INFLIGHT: usize = 32;
const MAX_RECENT: usize = 64;
const EXPIRY: Duration = Duration::from_secs(2);

struct Partial {
    created: Instant,
    data: Vec<u8>,
    seen: Vec<bool>,
    received: usize,
}

/// Bornes indépendantes par session ; les fragments perdus expirent.
#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<u64, Partial>,
    recent: VecDeque<u64>,
}

impl Reassembler {
    pub fn expire(&mut self, now: Instant) {
        self.partial
            .retain(|_, p| now.saturating_duration_since(p.created) < EXPIRY);
    }

    pub fn push(&mut self, packet: &[u8], now: Instant) -> Result<Option<Vec<u8>>, Error> {
        self.expire(now);
        if packet.len() <= HEADER || &packet[..4] != MAGIC {
            return Err(Error::Protocol);
        }
        let id = u64::from_be_bytes(packet[4..12].try_into().map_err(|_| Error::Protocol)?);
        let total = usize::from(u16::from_be_bytes([packet[12], packet[13]]));
        let offset = usize::from(u16::from_be_bytes([packet[14], packet[15]]));
        let payload = &packet[HEADER..];
        if !(MIN_FRAME..=MAX_FRAME).contains(&total)
            || offset >= total
            || payload.len() > total - offset
        {
            return Err(Error::Protocol);
        }
        if self.recent.contains(&id) {
            return Ok(None);
        }
        if !self.partial.contains_key(&id) && self.partial.len() >= MAX_INFLIGHT {
            return Err(Error::DatagramQuota);
        }
        let partial = self.partial.entry(id).or_insert_with(|| Partial {
            created: now,
            data: vec![0; total],
            seen: vec![false; total],
            received: 0,
        });
        if partial.data.len() != total {
            return Err(Error::Protocol);
        }
        // Refuser une collision avant de modifier l'état, même en cas de recouvrement partiel.
        for (i, byte) in payload.iter().enumerate() {
            let pos = offset + i;
            if partial.seen[pos] && partial.data[pos] != *byte {
                return Err(Error::Protocol);
            }
        }
        for (i, byte) in payload.iter().enumerate() {
            let pos = offset + i;
            if !partial.seen[pos] {
                partial.seen[pos] = true;
                partial.data[pos] = *byte;
                partial.received += 1;
            }
        }
        if partial.received != total {
            return Ok(None);
        }
        let frame = self.partial.remove(&id).ok_or(Error::Protocol)?.data;
        self.recent.push_back(id);
        if self.recent.len() > MAX_RECENT {
            self.recent.pop_front();
        }
        Ok(Some(frame))
    }
}

/// Découpe dans la limite annoncée par QUIC, sans fragmentation IP volontaire.
pub fn fragment(frame: &[u8], id: u64, max_datagram: usize) -> Result<Vec<Vec<u8>>, Error> {
    if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
        return Err(Error::FrameSize);
    }
    let size = max_datagram
        .checked_sub(HEADER)
        .filter(|n| *n > 0)
        .ok_or(Error::DatagramUnavailable)?;
    // Interdit les fragmentations pathologiques et borne le coût d'envoi.
    if size < 64 {
        return Err(Error::DatagramUnavailable);
    }
    let mut packets = Vec::new();
    for (i, chunk) in frame.chunks(size).enumerate() {
        let mut packet = Vec::with_capacity(HEADER + chunk.len());
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        packet.extend_from_slice(&((i * size) as u16).to_be_bytes());
        packet.extend_from_slice(chunk);
        packets.push(packet);
    }
    Ok(packets)
}

// Produit un seul fragment à partir de l'offset courant : le plafond peut
// évoluer au cours d'une même trame sans modifier les octets déjà envoyés.
fn fragment_at(
    frame: &[u8],
    id: u64,
    offset: usize,
    max: usize,
) -> Result<(Vec<u8>, usize), Error> {
    let size = max
        .checked_sub(HEADER)
        .filter(|n| *n >= 64)
        .ok_or(Error::DatagramUnavailable)?;
    let end = frame.len().min(offset + size);
    let mut packet = Vec::with_capacity(HEADER + end - offset);
    packet.extend_from_slice(MAGIC);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    packet.extend_from_slice(&(offset as u16).to_be_bytes());
    packet.extend_from_slice(&frame[offset..end]);
    Ok((packet, end))
}

/// Session expérimentale : négociation explicite KVD1 sur le flux authentifié.
/// Une instance, et donc ses quotas, appartient à une seule session déjà autorisée.
pub struct DatagramSession {
    session: Session,
    reassembly: Reassembler,
    next_id: u64,
    sent_frames: u64,
    sent_fragments: u64,
    received_fragments: u64,
    send_errors: u64,
    largest_accepted_fragment: usize,
    received_frames: u64,
}
impl Session {
    pub async fn into_datagram_lab(mut self) -> Result<DatagramSession, Error> {
        if self.connection.max_datagram_size().is_none() {
            self.close();
            return Err(Error::DatagramUnavailable);
        }
        let result = async {
            self.send
                .write_all(MAGIC)
                .await
                .map_err(|_| Error::Transport)?;
            let mut peer = [0; 4];
            self.recv
                .read_exact(&mut peer)
                .await
                .map_err(|_| Error::Transport)?;
            if &peer != MAGIC {
                return Err(Error::Protocol);
            }
            Ok(())
        };
        match tokio::time::timeout(DEADLINE, result).await {
            Ok(Ok(())) => Ok(DatagramSession {
                session: self,
                reassembly: Reassembler::default(),
                next_id: 0,
                sent_frames: 0,
                sent_fragments: 0,
                received_fragments: 0,
                send_errors: 0,
                largest_accepted_fragment: 0,
                received_frames: 0,
            }),
            Ok(Err(e)) => {
                self.close();
                Err(e)
            }
            Err(_) => {
                self.close();
                Err(Error::Timeout)
            }
        }
    }
}
impl DatagramSession {
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        // La limite Quinn peut diminuer entre deux fragments, ou entre la lecture
        // de max_datagram_size et send_datagram. Ne jamais renvoyer un fragment
        // déjà accepté ; réessayer uniquement l'offset courant après TooLarge.
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
            return Err(Error::FrameSize);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Protocol)?;
        let mut offset = 0;
        let mut retries = 0;
        while offset < frame.len() {
            let max = self
                .session
                .connection
                .max_datagram_size()
                .ok_or(Error::DatagramUnavailable)?;
            let (packet, end) = fragment_at(frame, id, offset, max)?;
            let len = packet.len();
            match self.session.connection.send_datagram(packet.into()) {
                Ok(()) => {
                    self.sent_fragments += 1;
                    self.largest_accepted_fragment = self.largest_accepted_fragment.max(len);
                    offset = end;
                    retries = 0;
                }
                Err(quinn::SendDatagramError::TooLarge) if retries < 2 => {
                    self.send_errors += 1;
                    retries += 1;
                }
                Err(_) => {
                    self.send_errors += 1;
                    return Err(Error::Transport);
                }
            }
        }
        self.sent_frames += 1;
        Ok(())
    }
    pub async fn receive_frame(&mut self, timeout: Duration) -> Result<Vec<u8>, Error> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let packet = tokio::time::timeout_at(deadline, self.session.connection.read_datagram())
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|_| Error::Transport)?;
            self.received_fragments += 1;
            if let Some(frame) = self.reassembly.push(&packet, Instant::now())? {
                self.received_frames += 1;
                return Ok(frame);
            }
        }
    }
    /// Instantané local LAB_ONLY sans contenu de trame ni identité.
    pub fn diagnostics(&self) -> String {
        let s = self.session.connection.stats();
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        format!("{{\"event\":\"datagram_stats\",\"mode\":\"LAB_ONLY\",\"unix_ms\":{},\"udp_payload_mtu\":{},\"max_datagram\":{},\"sent_frames\":{},\"sent_fragments\":{},\"send_errors\":{},\"largest_accepted_fragment\":{},\"received_frames\":{},\"received_fragments\":{},\"pending_frames\":{},\"lost_packets\":{},\"black_holes\":{},\"probes_sent\":{},\"probes_lost\":{}}}", unix_ms, s.path.current_mtu, self.session.connection.max_datagram_size().unwrap_or(0), self.sent_frames, self.sent_fragments, self.send_errors, self.largest_accepted_fragment, self.received_frames, self.received_fragments, self.reassembly.partial.len(), s.path.lost_packets, s.path.black_holes_detected, s.path.sent_plpmtud_probes, s.path.lost_plpmtud_probes)
    }
    pub fn close(&self) {
        self.session.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reversed_duplicate_missing_and_expiry() {
        let now = Instant::now();
        let frame = vec![42; 1518];
        let parts = fragment(&frame, 7, 600).unwrap();
        let mut r = Reassembler::default();
        assert_eq!(r.push(&parts[2], now).unwrap(), None);
        assert_eq!(r.push(&parts[2], now).unwrap(), None);
        assert_eq!(r.push(&parts[0], now).unwrap(), None);
        assert_eq!(r.push(&parts[1], now).unwrap(), Some(frame));
        assert_eq!(r.push(&parts[0], now).unwrap(), None);
        let missing = fragment(&[1; 1000], 8, 600).unwrap();
        r.push(&missing[0], now).unwrap();
        r.expire(now + EXPIRY);
        assert_eq!(r.push(&missing[1], now + EXPIRY).unwrap(), None);
    }
    #[test]
    fn changing_datagram_ceiling_preserves_offsets_and_reassembles() {
        let frame: Vec<u8> = (0..1518).map(|n| (n % 251) as u8).collect();
        let (first, offset) = fragment_at(&frame, 5, 0, 1000).unwrap();
        let (second, end) = fragment_at(&frame, 5, offset, 400).unwrap();
        let (third, final_offset) = fragment_at(&frame, 5, end, 400).unwrap();
        assert_eq!(final_offset, frame.len());
        assert!(second.len() <= 400 && third.len() <= 400);
        let mut receiver = Reassembler::default();
        let now = Instant::now();
        assert_eq!(receiver.push(&third, now).unwrap(), None);
        assert_eq!(receiver.push(&first, now).unwrap(), None);
        assert_eq!(receiver.push(&second, now).unwrap(), Some(frame));
        assert!(matches!(
            fragment_at(&[0; 64], 1, 0, 79),
            Err(Error::DatagramUnavailable)
        ));
    }
    #[test]
    fn rejects_quota_collision_and_bad_headers() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        for id in 0..MAX_INFLIGHT as u64 {
            r.push(&fragment(&[1; 1000], id, 600).unwrap()[0], now)
                .unwrap();
        }
        assert!(matches!(
            r.push(&fragment(&[1; 1000], 99, 600).unwrap()[0], now),
            Err(Error::DatagramQuota)
        ));
        let mut collision = fragment(&[2; 1000], 0, 600).unwrap().remove(0);
        assert!(matches!(r.push(&collision, now), Err(Error::Protocol)));
        collision[0] = 0;
        assert!(matches!(r.push(&collision, now), Err(Error::Protocol)));
        assert!(matches!(
            fragment(&[0; 64], 0, 30),
            Err(Error::DatagramUnavailable)
        ));
    }
}
