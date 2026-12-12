//! Collecte sur le même canal authentifié et le même processus détenu.
//! Les notifications sont activées AVANT HOLD release : le cache de 100 logs
//! peut perdre le handshake pendant l'initialisation DHCP bloquante Windows.
//! Source officielle OpenVPN v2.7.8, dc1f569087135894ac2703aeabd7a960ee9452d4 :
//! manage.c/man_process_command journalise la commande avant man_hold, qui
//! produit son ACK avant le retour de management_hold et l'initialisation TLS.
//! errlevel.h : D_MANAGEMENT_DEBUG = LOGLEV(3, 70, M_DEBUG), donc verb 3 suffit.
//! Les epochs backend ne sont pas l'horloge UTC Rust (compat-gettimeofday.c).
use crate::udp_receive_buffer::{ReceiveBuffer, ReceiveBufferObservation};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::{Duration, Instant};

const MAX_LINE: usize = 4096;
const MAX_FRAMES: usize = 256;
const MAX_REPLY: usize = 128 * 1024;

#[derive(Debug)]
struct ObservationFailure(&'static str);

impl std::fmt::Display for ObservationFailure {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(self.0)
    }
}

impl std::error::Error for ObservationFailure {}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, ObservationFailure(reason))
}

#[cfg(feature = "lab-probe")]
pub(super) fn failure_reason(error: &io::Error) -> &'static str {
    if let Some(failure) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ObservationFailure>())
    {
        return failure.0;
    }
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "collection timeout",
        io::ErrorKind::UnexpectedEof => "management channel closed",
        io::ErrorKind::PermissionDenied => "lease or ownership denied",
        _ => "collection or ownership unavailable",
    }
}

fn timestamp(text: &str) -> io::Result<u64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("invalid observation timestamp"));
    }
    text.parse::<u64>()
        .ok()
        .filter(|n| *n != 0)
        .ok_or_else(|| invalid("invalid observation timestamp"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Pending,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Held,
    AwaitingBarrier,
    AwaitingAck,
    Released,
}

impl Phase {
    #[cfg(feature = "lab-probe")]
    fn name(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::AwaitingBarrier => "awaiting_barrier",
            Self::AwaitingAck => "awaiting_ack",
            Self::Released => "released",
        }
    }
}

#[derive(Clone, Copy)]
enum StateSource {
    Notification,
    Snapshot,
}

const RELEASE_BARRIER: &str = "MANAGEMENT: CMD 'hold release'";

#[derive(Debug)]
pub(super) struct Evidence {
    expected_ip: String,
    require_assigned_ip: bool,
    phase: Phase,
    barrier: Option<u64>,
    last_log: u64,
    last_state: u64,
    last_notification: Option<String>,
    initial_snapshot: Option<String>,
    connected: Option<u64>,
    tls: Option<u64>,
    aes: Option<u64>,
    receive_buffer_request: Option<ReceiveBuffer>,
    receive_buffer_observed: Option<ReceiveBufferObservation>,
    failed: bool,
}

impl Evidence {
    #[cfg(feature = "lab-probe")]
    pub(super) fn new(role: u8) -> io::Result<Self> {
        if !(1..=2).contains(&role) {
            return Err(invalid("invalid observation role"));
        }
        Ok(Self::for_address(Ipv4Addr::new(10, 253, 125, role), false))
    }

    fn for_address(ip: Ipv4Addr, require_assigned_ip: bool) -> Self {
        Self {
            expected_ip: ip.to_string(),
            require_assigned_ip,
            phase: Phase::Held,
            barrier: None,
            last_log: 0,
            last_state: 0,
            last_notification: None,
            initial_snapshot: None,
            connected: None,
            tls: None,
            aes: None,
            receive_buffer_request: None,
            receive_buffer_observed: None,
            failed: false,
        }
    }

    fn fail<T>(&mut self, reason: &'static str) -> io::Result<T> {
        self.failed = true;
        self.connected = None;
        self.tls = None;
        self.aes = None;
        self.receive_buffer_observed = None;
        Err(invalid(reason))
    }

    #[cfg(feature = "lab-probe")]
    pub(super) fn set_receive_buffer(&mut self, budget: Option<ReceiveBuffer>) {
        self.receive_buffer_request = budget;
    }

    #[cfg(feature = "lab-probe")]
    pub(super) fn receive_buffer(&self) -> Option<(ReceiveBuffer, ReceiveBufferObservation)> {
        self.receive_buffer_request.zip(self.receive_buffer_observed)
    }

    fn begin_release(&mut self) -> io::Result<()> {
        if self.failed || self.phase != Phase::Held {
            return self.fail("observation session cannot be reused");
        }
        self.phase = Phase::AwaitingBarrier;
        Ok(())
    }

    fn acknowledge_release(&mut self) -> io::Result<()> {
        if self.failed || self.phase != Phase::AwaitingAck || self.barrier.is_none() {
            return self.fail("release ACK without unique backend barrier");
        }
        self.phase = Phase::Released;
        Ok(())
    }

    fn current(&self, time: u64) -> bool {
        self.phase == Phase::Released && self.barrier.is_some_and(|start| time >= start)
    }

    #[cfg(feature = "lab-probe")]
    fn log_refusal_diagnostic(
        &self,
        category: &'static str,
        time: u64,
        flags: &str,
        tls13_format: bool,
        aes256_format: bool,
    ) -> String {
        // Capture AVANT fail() : les preuves de négociation sont effacées sur
        // refus. Ne jamais exporter le texte natif, les certificats ou les clés.
        format!(
            "LAB_ONLY log_refused=true category={category} event_epoch={time} previous_epoch={} backend_barrier_epoch={} phase={} before_barrier={} out_of_order={} invalid_flags={} invalid_flag_byte={} tls13_format={tls13_format} previous_tls_epoch={} tls_seen={} aes256_format={aes256_format} previous_aes_epoch={} aes_seen={}",
            self.last_log,
            self.barrier.unwrap_or(0),
            self.phase.name(),
            self.barrier.is_some_and(|start| time < start),
            time < self.last_log,
            !flags.bytes().all(|b| b"IFNWD".contains(&b)),
            flags.bytes().find(|b| !b"IFNWD".contains(b)).map_or(0, u16::from),
            self.tls.unwrap_or(0),
            self.tls.is_some(),
            self.aes.unwrap_or(0),
            self.aes.is_some(),
        )
    }

    fn log(&mut self, frame: &str) -> io::Result<()> {
        if self.failed {
            return Err(invalid("observation session invalidated"));
        }
        let mut fields = frame.splitn(3, ',');
        let time = timestamp(fields.next().unwrap_or(""))?;
        let flags = fields.next().ok_or_else(|| invalid("missing log flags"))?;
        let message = fields
            .next()
            .ok_or_else(|| invalid("missing log message"))?;
        let tls13_format = message.starts_with("Control Channel: TLSv1.3, cipher ");
        #[cfg(feature = "lab-probe")]
        let aes256_format = message
            .strip_prefix("Data Channel: cipher 'AES-256-GCM'")
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(", "));
        if !flags.bytes().all(|b| b"IFNWD".contains(&b)) || time < self.last_log {
            #[cfg(feature = "lab-probe")]
            eprintln!("LAB_ONLY log_chronology_refused=true event_epoch={time} previous_epoch={} invalid_flags={}",
                self.last_log, !flags.bytes().all(|b| b"IFNWD".contains(&b)));
            #[cfg(feature = "lab-probe")]
            eprintln!(
                "{}",
                self.log_refusal_diagnostic("chronology", time, flags, tls13_format, aes256_format)
            );
            return self.fail("invalid log chronology or flags");
        }
        if flags.contains('F')
            || message.contains("TLS Error")
            || message.contains("VERIFY ERROR")
            || message.contains("certificate hash verification failed")
            || message.contains("Exiting due to fatal error")
            || message.starts_with("SIGUSR1[")
            || message.starts_with("SIGHUP[")
            || message.contains("Initialization Sequence Completed With Errors")
        {
            return self.fail("backend failure or restart observed");
        }
        if message == RELEASE_BARRIER {
            if self.phase != Phase::AwaitingBarrier || self.barrier.is_some() || flags != "D" {
                return self.fail("unexpected or duplicate release barrier");
            }
            self.barrier = Some(time);
            self.phase = Phase::AwaitingAck;
        }
        if let Some(request) = self.receive_buffer_request {
            if message.starts_with("NOTE: setsockopt SO_RCVBUF=") {
                return self.fail("backend refused UDP receive buffer");
            }
            if message.starts_with("Socket Buffers:") {
                if !self.current(time) || self.receive_buffer_observed.is_some() {
                    return self.fail("UDP receive buffer outside current socket");
                }
                self.receive_buffer_observed = Some(match request.observe(message) {
                    Ok(receipt) => receipt,
                    Err(_) => return self.fail("effective UDP receive buffer not verified"),
                });
            }
        }
        // Un dump d'options ou une ligne contenant seulement les bons mots
        // n'est pas une preuve de négociation. Seuls les messages natifs exacts.
        if message.starts_with("Control Channel:") {
            if !self.current(time) || !tls13_format || self.tls.is_some() {
                #[cfg(feature = "lab-probe")]
                eprintln!(
                    "{}",
                    self.log_refusal_diagnostic("tls", time, flags, tls13_format, aes256_format)
                );
                return self.fail("TLS session changed or unavailable");
            }
            self.tls = Some(time);
        }
        if let Some(suffix) = message.strip_prefix("Data Channel: cipher 'AES-256-GCM'") {
            if !self.current(time)
                || self.tls.is_none_or(|tls| tls > time)
                || !(suffix.is_empty() || suffix.starts_with(", "))
                || self.aes.is_some()
            {
                #[cfg(feature = "lab-probe")]
                eprintln!(
                    "{}",
                    self.log_refusal_diagnostic("data", time, flags, tls13_format, aes256_format)
                );
                return self.fail("data channel session changed or unavailable");
            }
            self.aes = Some(time);
        } else if message.starts_with("Data Channel:") {
            #[cfg(feature = "lab-probe")]
            eprintln!(
                "{}",
                self.log_refusal_diagnostic("cipher", time, flags, tls13_format, aes256_format)
            );
            return self.fail("unexpected negotiated data cipher");
        }
        self.last_log = time;
        Ok(())
    }

    fn state(&mut self, frame: &str, source: StateSource) -> io::Result<State> {
        if self.failed {
            return Err(invalid("observation session invalidated"));
        }
        if !frame.is_ascii() {
            return self.fail("non ASCII state metadata");
        }
        let fields: Vec<_> = frame.split(',').collect();
        if !(3..=9).contains(&fields.len()) {
            return self.fail("invalid state field count");
        }
        let time = timestamp(fields[0])?;
        if fields
            .get(3)
            .is_some_and(|ip| !ip.is_empty() && *ip != self.expected_ip)
        {
            return self.fail("unexpected management tunnel address");
        }
        let pending = matches!(
            fields[1],
            "INITIAL"
                | "CONNECTING"
                | "WAIT"
                | "AUTH"
                | "GET_CONFIG"
                | "ASSIGN_IP"
                | "ADD_ROUTES"
                | "RESOLVE"
                | "TCP_CONNECT"
                | "AUTH_PENDING"
        );
        if matches!(source, StateSource::Snapshot) {
            // Un instantané peut précéder le dernier log. Il doit reproduire
            // exactement la dernière notification, jamais créer une preuve TLS
            // ou CONNECTED. Avant la première notification, seul l'état pending
            // historique du processus encore en HOLD est admissible sans preuve.
            let matches = self.last_notification.as_deref().map_or_else(
                || {
                    pending
                        && self.barrier.is_some_and(|start| time <= start)
                        && self
                            .initial_snapshot
                            .as_deref()
                            .is_none_or(|old| old == frame)
                },
                |latest| latest == frame,
            );
            if self.phase != Phase::Released || !matches {
                return self.fail("state snapshot does not match observed session");
            }
            if self.last_notification.is_none() {
                self.initial_snapshot = Some(frame.to_owned());
            }
            return Ok(if fields[1] == "CONNECTED" {
                State::Connected
            } else {
                State::Pending
            });
        }
        // manage.c/management_set_state capture e.timestamp, puis
        // log_entry_print(LOG_ECHO_TO_LOG) appelle msg(D_MANAGEMENT, ...)
        // AVANT man_output_list_push(STATE). Cet écho LOG peut actualiser now
        // et précéder le STATE d'epoch inférieure : ordre par type seulement.
        if !self.current(time) || time < self.last_state {
            return self.fail("invalid state chronology or session");
        }
        if fields[1] == "CONNECTED" {
            if self.require_assigned_ip && fields.get(3) != Some(&self.expected_ip.as_str()) {
                return self.fail("assigned address not observed");
            }
            if fields[2] != "SUCCESS" {
                return self.fail(match fields[2] {
                    "ERROR" => "backend CONNECTED with initialization errors",
                    "ROUTE_ERROR" => "backend CONNECTED with route errors",
                    _ => "backend CONNECTED without SUCCESS",
                });
            }
            if self.connected.is_some() || self.tls.is_none_or(|tls| tls > time) {
                return self.fail("CONNECTED belongs to a different session");
            }
            self.connected = Some(time);
            self.last_state = time;
            self.last_notification = Some(frame.to_owned());
            return Ok(State::Connected);
        }
        if self.connected.is_some() || !pending {
            return self.fail("backend state lost, restarted or unknown");
        }
        self.last_state = time;
        self.last_notification = Some(frame.to_owned());
        Ok(State::Pending)
    }

    pub(super) fn ready(&self) -> bool {
        !self.failed
            && self.phase == Phase::Released
            && self
                .connected
                .zip(self.tls)
                .is_some_and(|(state, tls)| state >= tls)
            && self.aes.is_some()
            && (self.receive_buffer_request.is_none() || self.receive_buffer_observed.is_some())
    }

    #[cfg(feature = "lab-probe")]
    pub(super) fn binding(&self) -> io::Result<crate::engine_binding::FirstTlsSession> {
        if !self.ready() {
            return Err(invalid("first TLS session unavailable"));
        }
        Ok(crate::engine_binding::FirstTlsSession {
            barrier: self
                .barrier
                .ok_or_else(|| invalid("missing HOLD barrier"))?,
            tls: self.tls.ok_or_else(|| invalid("missing TLS"))?,
            aes: self.aes.ok_or_else(|| invalid("missing cipher"))?,
            connected: self
                .connected
                .ok_or_else(|| invalid("missing backend state"))?,
        })
    }

    #[cfg(feature = "lab-probe")]
    pub(super) fn diagnostic(&self) -> String {
        // Métadonnées numériques/catégories seulement ; aucun texte backend.
        format!(
            "state_connected={} state_epoch={} tls13={} tls_epoch={} aes256gcm={} aes_epoch={} backend_barrier_epoch={} release_ack={} backend_log_epoch={} backend_state_epoch={}",
            self.connected.is_some(),
            self.connected.unwrap_or(0),
            self.tls.is_some(),
            self.tls.unwrap_or(0),
            self.aes.is_some(),
            self.aes.unwrap_or(0),
            self.barrier.unwrap_or(0),
            self.phase == Phase::Released,
            self.last_log,
            self.last_state,
        )
    }
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    LogOn,
    StateOn,
    Release,
    State,
}

impl Command {
    fn request(self) -> &'static [u8] {
        match self {
            Self::LogOn => b"log on\n",
            Self::StateOn => b"state on\n",
            Self::Release => b"hold release\n",
            Self::State => b"state\n",
        }
    }
    fn response(self) -> &'static str {
        match self {
            Self::LogOn => "SUCCESS: real-time log notification set to ON",
            Self::StateOn => "SUCCESS: real-time state notification set to ON",
            Self::Release => "SUCCESS: hold release succeeded",
            Self::State => "END",
        }
    }
}

pub(super) struct Channel {
    input: BufReader<TcpStream>,
    pub(super) evidence: Evidence,
    log_on: bool,
    state_on: bool,
    last_wall: Option<u64>,
}

impl Channel {
    #[cfg(feature = "lab-probe")]
    pub(super) fn new(stream: TcpStream, role: u8) -> io::Result<Self> {
        Ok(Self {
            input: BufReader::new(stream),
            evidence: Evidence::new(role)?,
            log_on: false,
            state_on: false,
            last_wall: None,
        })
    }

    pub(super) fn for_client(stream: TcpStream, expected_ip: Ipv4Addr) -> Self {
        Self {
            input: BufReader::new(stream),
            evidence: Evidence::for_address(expected_ip, true),
            log_on: false,
            state_on: false,
            last_wall: None,
        }
    }

    pub(super) fn stream(&self) -> &TcpStream {
        self.input.get_ref()
    }

    fn check_clock(
        &mut self,
        deadline: Instant,
        now: &mut impl FnMut() -> io::Result<u64>,
    ) -> io::Result<()> {
        // Horloge d'autorité distincte : ni release ni epoch backend ne lui
        // sont comparés. La fermeture vérifie aussi bail/politique courants.
        let wall = now()?;
        if wall == 0 || self.last_wall.is_some_and(|previous| wall < previous) {
            return Err(invalid("authority clock moved backwards"));
        }
        self.last_wall = Some(wall);
        // La vérification crypto/journal ne peut prolonger l'échéance de lecture.
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    fn line(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream().set_read_timeout(Some(remaining))?;
            // Une échéance absolue revérifiée à CHAQUE remplissage. read_until
            // peut effectuer plusieurs recv avec le même timeout relatif.
            let chunk = match self.input.fill_buf() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => return Err(e),
                Ok([]) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(chunk) => chunk,
            };
            let length = chunk
                .iter()
                .position(|b| *b == b'\n')
                .map_or(chunk.len(), |n| n + 1);
            if bytes.len() + length > MAX_LINE + 1 {
                return Err(invalid("management line bound exceeded"));
            }
            bytes.extend_from_slice(&chunk[..length]);
            self.input.consume(length);
            if bytes.last() != Some(&b'\n') {
                continue;
            }
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            if bytes.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                return Err(invalid("management control byte refused"));
            }
            return Ok(bytes);
        }
    }

    pub(super) fn command(
        &mut self,
        command: Command,
        deadline: Instant,
        mut now: impl FnMut() -> io::Result<u64>,
    ) -> io::Result<Option<State>> {
        let result = self.exchange(command, deadline, &mut now);
        if result.is_err() {
            self.evidence.failed = true;
            self.evidence.connected = None;
            self.evidence.tls = None;
            self.evidence.aes = None;
        }
        result
    }

    fn exchange(
        &mut self,
        command: Command,
        deadline: Instant,
        now: &mut impl FnMut() -> io::Result<u64>,
    ) -> io::Result<Option<State>> {
        if self.evidence.failed {
            return Err(invalid("observation session invalidated"));
        }
        self.check_clock(deadline, now)?;
        match command {
            Command::LogOn if !self.log_on && self.evidence.phase == Phase::Held => (),
            Command::StateOn if !self.state_on && self.evidence.phase == Phase::Held => (),
            Command::Release if self.log_on && self.state_on => self.evidence.begin_release()?,
            Command::State if self.evidence.phase == Phase::Released => (),
            _ => return Err(invalid("unexpected or repeated management command")),
        }
        self.stream().set_write_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))?;
        self.input.get_mut().write_all(command.request())?;
        let mut size = 0;
        let mut state = None;
        for _ in 0..MAX_FRAMES {
            let bytes = self.line(deadline)?;
            size += bytes.len() + 2;
            if size > MAX_REPLY {
                return Err(invalid("management reply bound exceeded"));
            }
            self.check_clock(deadline, now)?;
            let text = String::from_utf8_lossy(&bytes);
            if let Some(log) = text.strip_prefix(">LOG:") {
                self.evidence.log(log)?;
            } else if let Some(observed) = text.strip_prefix(">STATE:") {
                self.evidence.state(observed, StateSource::Notification)?;
            } else if bytes.is_ascii() && text == command.response() {
                if matches!(command, Command::State) && state.is_none() {
                    return Err(invalid("missing state response"));
                }
                match command {
                    Command::LogOn => self.log_on = true,
                    Command::StateOn => self.state_on = true,
                    Command::Release => self.evidence.acknowledge_release()?,
                    Command::State => (),
                }
                return Ok(state);
            } else if matches!(command, Command::State) && !text.starts_with('>') && state.is_none()
            {
                state = Some(self.evidence.state(&text, StateSource::Snapshot)?);
            } else {
                return Err(invalid("unexpected management response"));
            }
        }
        Err(invalid("management frame bound exceeded"))
    }
}

#[cfg(all(test, feature = "lab-probe"))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{Shutdown, TcpListener};

    #[test]
    fn diagnostic_reasons_never_export_foreign_error_text() {
        assert_eq!(
            failure_reason(&invalid("invalid state chronology")),
            "invalid state chronology"
        );
        assert_eq!(
            failure_reason(&io::Error::other("private OS or backend text")),
            "collection or ownership unavailable"
        );
        assert_eq!(
            failure_reason(&io::ErrorKind::TimedOut.into()),
            "collection timeout"
        );
    }

    const TLS: &str = "101,I,Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384";
    const AES: &str = "102,I,Data Channel: cipher 'AES-256-GCM', peer-id: 0";
    const CONNECTED: &str = "103,CONNECTED,SUCCESS,,198.18.20.4,31285,198.18.20.1,31285";

    fn evidence() -> Evidence {
        let mut evidence = Evidence::new(1).unwrap();
        evidence.begin_release().unwrap();
        evidence
            .log("100,D,MANAGEMENT: CMD 'hold release'")
            .unwrap();
        evidence.acknowledge_release().unwrap();
        evidence
    }

    #[test]
    fn udp_receive_buffer_is_observed_on_the_current_socket_before_ready() {
        let budget = Some(ReceiveBuffer::new(1_048_576).unwrap());
        let message = "102,I,Socket Buffers: R=[212992->1048576] S=[212992->212992]";
        let mut current = evidence();
        current.set_receive_buffer(budget);
        current.log(TLS).unwrap();
        current.log(AES).unwrap();
        current.state(CONNECTED, StateSource::Notification).unwrap();
        assert!(!current.ready());
        current.log(message).unwrap();
        assert!(current.ready());
        assert_eq!(current.receive_buffer().unwrap().1.effective_bytes, 1_048_576);
        assert!(current.log(message).is_err());
        assert!(!current.ready());

        let mut held = Evidence::new(1).unwrap();
        held.set_receive_buffer(budget);
        assert!(held.log(message).is_err());

        for bad in [
            "101,W,NOTE: setsockopt SO_RCVBUF=1048576 failed",
            "101,I,Socket Buffers: R=[212992->212992] S=[212992->212992]",
            "101,I,Socket Buffers: R=[212992->2097153] S=[212992->212992]",
        ] {
            let mut proof = evidence();
            proof.set_receive_buffer(budget);
            assert!(proof.log(bad).is_err());
            assert!(!proof.ready());
        }
    }

    #[test]
    fn refusal_diagnostics_separate_phase_shape_duplicate_and_chronology_without_backend_text() {
        let mut proof = evidence();
        let stale = proof.log_refusal_diagnostic("tls", 99, "I", true, false);
        assert!(stale.contains("event_epoch=99 previous_epoch=100 backend_barrier_epoch=100"));
        assert!(stale.contains("phase=released before_barrier=true out_of_order=true"));
        assert!(stale.contains("tls13_format=true previous_tls_epoch=0 tls_seen=false"));
        assert!(proof.log(&TLS.replace("101,", "99,")).is_err());
        assert!(!proof.ready());

        let mut proof = evidence();
        let shape = proof.log_refusal_diagnostic("tls", 101, "I", false, false);
        assert!(shape.contains("tls13_format=false previous_tls_epoch=0 tls_seen=false"));
        assert!(proof
            .log("101,I,Control Channel: private backend text")
            .is_err());

        let mut proof = evidence();
        proof.log(TLS).unwrap();
        let duplicate = proof.log_refusal_diagnostic("tls", 102, "I", true, false);
        assert!(duplicate.contains("tls13_format=true previous_tls_epoch=101 tls_seen=true"));
        assert!(proof.log(&TLS.replace("101,", "102,")).is_err());
        assert!(proof.tls.is_none());

        let mut proof = evidence();
        proof.log("102,I,private backend text").unwrap();
        let chronology = proof.log_refusal_diagnostic("chronology", 101, "X", true, false);
        assert!(chronology.contains("out_of_order=true invalid_flags=true invalid_flag_byte=88"));
        assert!(proof.log("101,X,private backend text").is_err());
        for diagnostic in [stale, shape, duplicate, chronology] {
            assert!(diagnostic.starts_with("LAB_ONLY log_refused=true category="));
            assert!(diagnostic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_ =.".contains(&b)));
            assert!(!diagnostic.contains("private backend text"));
        }
    }

    fn channel() -> (Channel, TcpStream) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (Channel::new(client, 1).unwrap(), server)
    }

    fn subscribed_channel() -> (Channel, TcpStream) {
        let (mut channel, mut server) = channel();
        server.write_all(b"SUCCESS: real-time state notification set to ON\nSUCCESS: real-time log notification set to ON\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        channel
            .command(Command::StateOn, deadline, || Ok(100))
            .unwrap();
        channel
            .command(Command::LogOn, deadline, || Ok(100))
            .unwrap();
        (channel, server)
    }

    fn released_channel() -> (Channel, TcpStream) {
        let (mut channel, mut server) = subscribed_channel();
        server
            .write_all(
                b">LOG:100,D,MANAGEMENT: CMD 'hold release'\nSUCCESS: hold release succeeded\n",
            )
            .unwrap();
        channel
            .command(
                Command::Release,
                Instant::now() + Duration::from_secs(1),
                || Ok(100),
            )
            .unwrap();
        (channel, server)
    }

    #[test]
    fn causal_barrier_accepts_backend_epoch_offsets_without_a_wall_clock_tolerance() {
        for backend_epoch in [99, 101] {
            let (mut channel, mut server) = subscribed_channel();
            write!(server, ">LOG:{backend_epoch},D,MANAGEMENT: CMD 'hold release'\nSUCCESS: hold release succeeded\n\
                >LOG:{backend_epoch},I,Control Channel: TLSv1.3, cipher TLS_AES_256_GCM_SHA384\n\
                >LOG:{backend_epoch},I,Data Channel: cipher 'AES-256-GCM'\n\
                >STATE:{backend_epoch},CONNECTED,SUCCESS,\n{backend_epoch},CONNECTED,SUCCESS,\nEND\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            channel
                .command(Command::Release, deadline, || Ok(100))
                .unwrap();
            assert!(!channel.evidence.ready());
            channel
                .command(Command::State, deadline, || Ok(100))
                .unwrap();
            assert!(channel.evidence.ready());
            assert_eq!(channel.evidence.barrier, Some(backend_epoch));
        }
    }

    #[test]
    fn only_causal_first_tls_observation_is_sent_to_engine_binding() {
        use crate::engine_binding::{
            tests::{fixture, process, TestAuthority},
            Binding, Stage,
        };
        // Socket TCP réelle, messages TLS et autorité fixtures : pas de tunnel.
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let service = authority.state.clone();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut binding = Binding::open(&mut authority, policy, deadline).unwrap();
        binding
            .advance(Stage::Suspended, process(), None, deadline)
            .unwrap();
        binding
            .advance(Stage::Held, process(), None, deadline)
            .unwrap();
        let (mut channel, mut server) = subscribed_channel();
        assert!(channel.evidence.binding().is_err());
        write!(server, ">LOG:100,D,MANAGEMENT: CMD 'hold release'\nSUCCESS: hold release succeeded\n>LOG:{TLS}\n>LOG:{AES}\n>STATE:{CONNECTED}\n{CONNECTED}\nEND\n").unwrap();
        channel
            .command(Command::Release, deadline, || {
                binding.check(deadline)?;
                Ok(100)
            })
            .unwrap();
        binding
            .advance(Stage::Released, process(), None, deadline)
            .unwrap();
        assert!(channel.evidence.binding().is_err());
        channel
            .command(Command::State, deadline, || {
                binding.check(deadline)?;
                Ok(100)
            })
            .unwrap();
        let observed = channel.evidence.binding().unwrap();
        assert_eq!(
            (
                observed.barrier,
                observed.tls,
                observed.aes,
                observed.connected
            ),
            (100, 101, 102, 103)
        );
        binding
            .advance(Stage::TlsObserved, process(), Some(observed), deadline)
            .unwrap();
        assert!(service.borrow().requests.last().unwrap().tls == Some(observed));
        server
            .write_all(b">STATE:104,RECONNECTING,tls-error\n")
            .unwrap();
        assert!(channel
            .command(Command::State, deadline, || {
                binding.check(deadline)?;
                Ok(100)
            })
            .is_err());
        assert!(channel.evidence.binding().is_err());
    }

    #[test]
    fn early_negotiation_missing_or_duplicate_barriers_and_wrong_order_fail_closed() {
        let barrier = ">LOG:100,D,MANAGEMENT: CMD 'hold release'\n";
        let ack = "SUCCESS: hold release succeeded\n";
        for response in [
            format!(">LOG:{TLS}\n{barrier}{ack}"),
            format!("{barrier}>LOG:{TLS}\n{ack}"),
            format!(">LOG:{AES}\n{barrier}{ack}"),
            format!("{barrier}>LOG:{AES}\n{ack}"),
            format!(">STATE:100,WAIT,,,\n{barrier}{ack}"),
            format!("{barrier}>STATE:100,WAIT,,,\n{ack}"),
            format!("{barrier}{barrier}{ack}"),
            ack.to_owned(),
            format!(">LOG:100,D,MANAGEMENT: CMD 'hold release' unexpected\n{ack}"),
            format!(">LOG:100,I,MANAGEMENT: CMD 'hold release'\n{ack}"),
            format!(">LOG:100,D,MANAGEMENT: CMD 'hold release '\n{ack}"),
        ] {
            let (mut channel, mut server) = subscribed_channel();
            server.write_all(response.as_bytes()).unwrap();
            assert!(
                channel
                    .command(
                        Command::Release,
                        Instant::now() + Duration::from_secs(1),
                        || Ok(100)
                    )
                    .is_err(),
                "{response}"
            );
            assert!(!channel.evidence.ready());
            assert!(channel.evidence.failed);
        }
        // Un backend déjà actif ne peut injecter sa barrière au moment de log on.
        let (mut channel, mut server) = channel();
        server.write_all(barrier.as_bytes()).unwrap();
        assert!(channel
            .command(
                Command::LogOn,
                Instant::now() + Duration::from_secs(1),
                || Ok(100)
            )
            .is_err());
    }

    #[test]
    fn barrier_without_ack_times_out_terminally_and_subscriptions_cannot_be_skipped() {
        let (mut channel, mut server) = subscribed_channel();
        server
            .write_all(b">LOG:100,D,MANAGEMENT: CMD 'hold release'\n")
            .unwrap();
        let error = channel
            .command(
                Command::Release,
                Instant::now() + Duration::from_millis(60),
                || Ok(100),
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(channel.evidence.phase, Phase::AwaitingAck);
        assert!(channel
            .command(
                Command::Release,
                Instant::now() + Duration::from_secs(1),
                || Ok(100)
            )
            .is_err());
        let (mut channel, _server) = self::channel();
        assert!(channel
            .command(
                Command::Release,
                Instant::now() + Duration::from_secs(1),
                || Ok(100)
            )
            .is_err());
    }

    #[test]
    fn duplicate_release_ack_barrier_tls_and_connected_cannot_start_another_session() {
        for extra in [
            ">LOG:103,D,MANAGEMENT: CMD 'hold release'\n".to_owned(),
            "SUCCESS: hold release succeeded\n".to_owned(),
            format!(">LOG:{}\n", TLS.replace("101,", "103,")),
            format!(">STATE:{CONNECTED}\n"),
            ">STATE:104,CONNECTED,SUCCESS,\n".to_owned(),
            ">STATE:104,WAIT,,,\n".to_owned(),
        ] {
            let (mut channel, mut server) = released_channel();
            write!(
                server,
                ">LOG:{TLS}\n>LOG:{AES}\n>STATE:{CONNECTED}\n{CONNECTED}\nEND\n{extra}"
            )
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            channel
                .command(Command::State, deadline, || Ok(100))
                .unwrap();
            assert!(channel.evidence.ready());
            assert!(
                channel
                    .command(Command::State, deadline, || Ok(100))
                    .is_err(),
                "{extra}"
            );
            assert!(!channel.evidence.ready());
        }
    }

    #[test]
    fn state_echo_can_overtake_notification_but_each_type_remains_monotonic() {
        let mut proof = evidence();
        proof.log(&TLS.replace("101,", "100,")).unwrap();
        proof.log(&AES.replace("102,", "100,")).unwrap();
        // manage.c/log_entry_print(LOG_ECHO_TO_LOG) appelle msg avant de
        // publier STATE. L'écho capture ici la seconde suivante du backend.
        proof
            .log("102,I,MANAGEMENT: >STATE:101,CONNECTED,SUCCESS,")
            .unwrap();
        proof
            .state("101,CONNECTED,SUCCESS,", StateSource::Notification)
            .unwrap();
        assert!(proof.ready());
        proof
            .state("101,CONNECTED,SUCCESS,", StateSource::Snapshot)
            .unwrap();
        assert!(proof.ready());

        let mut proof = evidence();
        proof.log("102,I,MANAGEMENT: >STATE:101,WAIT,,,").unwrap();
        proof
            .state("101,WAIT,,,", StateSource::Notification)
            .unwrap();
        proof.state("101,WAIT,,,", StateSource::Snapshot).unwrap();
        assert!(proof
            .state("100,AUTH,,,", StateSource::Notification)
            .is_err());
        assert!(!proof.ready());
        let mut proof = evidence();
        proof
            .state("102,WAIT,,,", StateSource::Notification)
            .unwrap();
        // L'ordre inverse ne supprime pas non plus la chronologie des logs.
        proof.log("101,I,informational").unwrap();
        assert!(proof.log("100,I,informational").is_err());
    }

    #[test]
    fn snapshots_preserve_initial_pending_and_never_create_or_replace_session_evidence() {
        let mut proof = evidence();
        for _ in 0..2 {
            assert_eq!(
                proof
                    .state("99,CONNECTING,,,,,,", StateSource::Snapshot)
                    .unwrap(),
                State::Pending
            );
            assert!(!proof.ready());
            assert!(proof.last_notification.is_none());
            assert_eq!(proof.last_state, 0);
        }
        proof
            .state("101,WAIT,,,", StateSource::Notification)
            .unwrap();
        proof.log("102,I,informational").unwrap();
        proof.state("101,WAIT,,,", StateSource::Snapshot).unwrap();
        assert!(proof
            .state("99,CONNECTING,,,,,,", StateSource::Snapshot)
            .is_err());
        for snapshot in [
            "101,WAIT,,,",
            "99,RECONNECTING,retry,",
            "100,CONNECTED,SUCCESS,",
        ] {
            assert!(
                evidence().state(snapshot, StateSource::Snapshot).is_err(),
                "{snapshot}"
            );
        }
        let mut proof = evidence();
        proof
            .state("99,CONNECTING,,,,,,", StateSource::Snapshot)
            .unwrap();
        assert!(proof.state("99,WAIT,,,", StateSource::Snapshot).is_err());
        for snapshot in [
            CONNECTED.replace("103,", "102,"),
            CONNECTED.replace("103,", "104,"),
            CONNECTED.replace("198.18.20.4", "198.18.20.3"),
            "103,WAIT,,,".to_owned(),
        ] {
            let mut proof = evidence();
            proof.log(TLS).unwrap();
            proof.log(AES).unwrap();
            proof.state(CONNECTED, StateSource::Notification).unwrap();
            assert!(
                proof.state(&snapshot, StateSource::Snapshot).is_err(),
                "{snapshot}"
            );
            assert!(!proof.ready());
        }
    }

    #[test]
    fn connected_requires_prior_tls_but_data_channel_may_follow_connected() {
        assert!(evidence()
            .state(CONNECTED, StateSource::Notification)
            .is_err());
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        proof.state(CONNECTED, StateSource::Notification).unwrap();
        assert!(!proof.ready());
        proof.log(&AES.replace("102,", "104,")).unwrap();
        assert!(proof.ready());
    }

    #[test]
    fn authority_clock_rollback_revocation_and_slow_checks_invalidate_even_valid_frames() {
        let (mut channel, mut server) = released_channel();
        server.write_all(b">LOG:100,I,informational\n").unwrap();
        let mut calls = 0;
        let error = channel
            .command(
                Command::State,
                Instant::now() + Duration::from_secs(1),
                || {
                    calls += 1;
                    Ok(if calls == 1 { 100 } else { 99 })
                },
            )
            .unwrap_err();
        assert_eq!(failure_reason(&error), "authority clock moved backwards");
        assert!(!channel.evidence.ready());

        let (mut channel, mut server) = released_channel();
        server.write_all(b">LOG:100,I,informational\n").unwrap();
        let mut calls = 0;
        let error = channel
            .command(
                Command::State,
                Instant::now() + Duration::from_secs(1),
                || {
                    calls += 1;
                    if calls == 1 {
                        Ok(100)
                    } else {
                        Err(io::ErrorKind::PermissionDenied.into())
                    }
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!channel.evidence.ready());

        let (mut channel, mut server) = released_channel();
        server.write_all(b">LOG:100,I,informational\n").unwrap();
        let error = channel
            .command(
                Command::State,
                Instant::now() + Duration::from_millis(30),
                || {
                    std::thread::sleep(Duration::from_millis(50));
                    Ok(100)
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!channel.evidence.ready());
    }

    #[test]
    fn notifications_survive_more_than_one_hundred_lines_before_connected() {
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        proof.log(AES).unwrap();
        // Reproduction de l'éviction possible pendant le DHCP : les preuves
        // vivent dans cette session, indépendamment du cache circulaire backend.
        for _ in 0..150 {
            proof.log("102,I,MANAGEMENT: CMD 'state'").unwrap();
        }
        assert!(!proof.ready());
        proof.state(CONNECTED, StateSource::Notification).unwrap();
        assert!(proof.ready());
        assert_eq!(proof.tls, Some(101));
        assert_eq!(proof.aes, Some(102));
        proof.state(CONNECTED, StateSource::Snapshot).unwrap();
        assert!(proof.ready());
    }

    #[test]
    fn options_and_matching_words_are_never_negotiation_evidence() {
        let mut proof = evidence();
        for line in [
            "101,I,data-ciphers AES-256-GCM; tls-version-min 1.3",
            "101,I,MANAGEMENT: CMD 'Control Channel: TLSv1.3'",
            "101,I,warning Data Channel: cipher 'AES-256-GCM'",
        ] {
            proof.log(line).unwrap();
        }
        assert!(proof.state(CONNECTED, StateSource::Notification).is_err());
        assert!(!proof.ready());
        assert!(proof.tls.is_none());
        assert!(proof.aes.is_none());
    }

    #[test]
    fn backend_stale_out_of_order_and_malformed_timestamps_are_refused() {
        for frame in [
            TLS.replace("101,", "99,"),
            TLS.replace("101,", "0,"),
            TLS.replace("101,", "+101,"),
            TLS.replace("101,", "18446744073709551616,"),
        ] {
            assert!(evidence().log(&frame).is_err(), "{frame}");
        }
        let mut proof = evidence();
        proof.log("102,I,informational").unwrap();
        assert!(proof.log(TLS).is_err());
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        assert!(proof
            .state(&CONNECTED.replace("103,", "99,"), StateSource::Notification)
            .is_err());
        let mut proof = evidence();
        proof
            .state("104,WAIT,,,", StateSource::Notification)
            .unwrap();
        assert!(proof.state(CONNECTED, StateSource::Notification).is_err());
    }

    #[test]
    fn reconnect_between_polls_invalidates_the_entire_session() {
        for state in [
            "103,RECONNECTING,ping-restart,",
            "103,EXITING,signal,",
            "103,CONNECTED,ERROR,",
            "103,CONNECTED,ROUTE_ERROR,",
        ] {
            let mut proof = evidence();
            proof.log(TLS).unwrap();
            proof.log(AES).unwrap();
            assert!(proof.state(state, StateSource::Notification).is_err());
            assert!(!proof.ready());
            assert!(proof.begin_release().is_err());
            assert!(proof.tls.is_none());
        }
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        proof.log(AES).unwrap();
        proof.state(CONNECTED, StateSource::Notification).unwrap();
        assert!(proof
            .state("104,CONNECTED,SUCCESS,", StateSource::Notification)
            .is_err());
        assert!(!proof.ready());
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        assert!(proof.log(TLS).is_err()); // Second handshake, même seconde.
    }

    #[test]
    fn missing_address_is_not_filled_in_and_other_roles_are_refused() {
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        assert!(proof.state(CONNECTED, StateSource::Notification).is_ok());
        assert!(proof.diagnostic().contains("state_connected=true"));
        let mut proof = evidence();
        proof.log(TLS).unwrap();
        assert!(proof
            .state(
                "103,CONNECTED,SUCCESS,10.253.125.1",
                StateSource::Notification
            )
            .is_ok());
        for frame in [
            "103,CONNECTED,SUCCESS,10.253.125.2",
            "103,UNKNOWN,SUCCESS,",
            "103,CONNECTED,success,",
            "103,CONNECTED,SUCCÈS,",
        ] {
            assert!(evidence().state(frame, StateSource::Notification).is_err());
        }
        assert!(Evidence::new(0).is_err());
    }

    #[test]
    fn cipher_changes_pin_failures_and_fatal_flags_never_qualify() {
        for frame in [
            "101,I,Control Channel: TLSv1.2, cipher TLS_AES_256_GCM_SHA384",
            "101,I,Control Channel: TLSv1.30, cipher foo",
            "102,I,Data Channel: cipher 'AES-128-GCM'",
            "102,I,Data Channel: cipher 'AES-256-GCM'garbage",
            "102,F,fatal localized diagnostic",
            "102,N,TLS Error: handshake failed",
            "102,I,VERIFY ERROR: leaf",
            "102,I,certificate hash verification failed",
            "102,I,Initialization Sequence Completed With Errors",
            "102,I,SIGUSR1[soft,ping-restart] received, process restarting",
        ] {
            let mut proof = evidence();
            if !frame.starts_with("101,") {
                proof.log(TLS).unwrap();
            }
            assert!(proof.log(frame).is_err(), "{frame}");
            assert!(!proof.ready());
        }
        assert!(evidence().log(AES).is_err());
    }

    #[test]
    fn demultiplexes_notifications_around_ack_and_state_end_without_losing_tcp_tail() {
        let (mut channel, mut server) = channel();
        server
            .write_all(
                b"SUCCESS: real-time state notification set to ON\r\n\
            >LOG:99,I,GetBestInterfaceEx: \xc9l\xe9ment introuvable\r\n\
            SUCCESS: real-time log notification set to ON\r\n",
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        channel
            .command(Command::StateOn, deadline, || Ok(104))
            .unwrap();
        channel
            .command(Command::LogOn, deadline, || Ok(104))
            .unwrap();
        // ACK et notifications partagent un paquet ; le tampon reste détenu.
        write!(
            server,
            ">LOG:100,D,MANAGEMENT: CMD 'hold release'\r\nSUCCESS: hold release succeeded\r\n>LOG:{TLS}\r\n>LOG:{AES}\r\n\
            >STATE:{CONNECTED}\r\n{CONNECTED}\r\nEND\r\n"
        )
        .unwrap();
        channel
            .command(Command::Release, deadline, || Ok(104))
            .unwrap();
        assert_eq!(
            channel
                .command(Command::State, deadline, || Ok(104))
                .unwrap(),
            Some(State::Connected)
        );
        assert!(channel.evidence.ready());
        let mut requests = vec![0; b"state on\nlog on\nhold release\nstate\n".len()];
        server.read_exact(&mut requests).unwrap();
        assert_eq!(requests, b"state on\nlog on\nhold release\nstate\n");
    }

    #[test]
    fn reconnect_hidden_by_latest_state_is_still_terminal() {
        let (mut channel, mut server) = channel();
        channel.evidence = evidence();
        write!(
            server,
            ">LOG:{TLS}\n>LOG:{AES}\n>STATE:102,RECONNECTING,retry,\n\
            {CONNECTED}\nEND\n"
        )
        .unwrap();
        assert!(channel
            .command(
                Command::State,
                Instant::now() + Duration::from_secs(1),
                || Ok(104)
            )
            .is_err());
        assert!(!channel.evidence.ready());
    }

    #[test]
    fn malformed_duplicate_empty_and_non_ascii_control_responses_fail_closed() {
        for bytes in [
            b"END\n".as_slice(),
            b"103,CONNECTED,SUCCESS,\n103,CONNECTED,SUCCESS,\nEND\n",
            b"103,CONNECTED,SUCCESS,\n>FATAL:private diagnostic\nEND\n",
            b"103,CONNECTED,SUCCESS,\n>HOLD:Waiting for hold release\nEND\n",
            b"103,CONNECTED,SUCCESS,\nEN\xc9\n",
            b"103,CONNECTED,SUCCESS,\x00\nEND\n",
            b"103,CONNECTED,SUCCESS,\rgarbage\nEND\n",
            b"103,CONNECTED,SUCCESS,",
            b">LOG:101,X,unknown flags\n",
            b">LOG:not-a-time,I,localized\n",
        ] {
            let (mut channel, mut server) = channel();
            channel.evidence = evidence();
            channel.evidence.log(TLS).unwrap();
            channel
                .evidence
                .state("103,CONNECTED,SUCCESS,", StateSource::Notification)
                .unwrap();
            server.write_all(bytes).unwrap();
            server.shutdown(Shutdown::Write).unwrap();
            assert!(channel
                .command(
                    Command::State,
                    Instant::now() + Duration::from_secs(1),
                    || Ok(104)
                )
                .is_err());
            assert!(!channel.evidence.ready());
        }
    }

    #[test]
    fn localized_log_encoding_and_all_three_read_bounds_are_enforced() {
        for message in [
            b">LOG:101,I,\xc9l\xe9ment introuvable\n".as_slice(),
            ">LOG:101,I,Élément introuvable\n".as_bytes(),
        ] {
            let (mut channel, mut server) = channel();
            server.write_all(message).unwrap();
            server
                .write_all(b"SUCCESS: real-time log notification set to ON\n")
                .unwrap();
            channel
                .command(
                    Command::LogOn,
                    Instant::now() + Duration::from_secs(1),
                    || Ok(104),
                )
                .unwrap();
            assert!(!channel.evidence.ready());
        }
        for response in [
            vec![b'x'; MAX_LINE + 2],
            ">LOG:101,I,x\n".repeat(MAX_FRAMES + 1).into_bytes(),
            format!(">LOG:101,I,{}\n", "x".repeat(3000))
                .repeat(45)
                .into_bytes(),
        ] {
            let (mut channel, mut server) = channel();
            channel.evidence = evidence();
            let writer = std::thread::spawn(move || {
                let _ = server.write_all(&response);
            });
            assert!(channel
                .command(
                    Command::State,
                    Instant::now() + Duration::from_secs(1),
                    || Ok(104)
                )
                .is_err());
            assert!(!channel.evidence.ready());
            drop(channel);
            writer.join().unwrap();
        }
    }

    #[test]
    fn slow_bytes_do_not_extend_absolute_deadline_and_timeout_poisoning_is_terminal() {
        let (mut channel, mut server) = channel();
        channel.evidence = evidence();
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                if server.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let error = channel
            .command(Command::State, start + Duration::from_millis(90), || {
                Ok(104)
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(channel
            .command(
                Command::State,
                Instant::now() + Duration::from_secs(1),
                || Ok(104)
            )
            .is_err());
        assert!(!channel.evidence.ready());
        drop(channel);
        writer.join().unwrap();
    }
}
