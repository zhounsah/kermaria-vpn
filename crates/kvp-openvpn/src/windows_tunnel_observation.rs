//! Collecte LAB sur le même canal authentifié et le même processus détenu.
//! Les notifications sont activées AVANT HOLD release : le cache de 100 logs
//! peut perdre le handshake pendant l'initialisation DHCP bloquante Windows.
//! Sources : OpenVPN v2.7.0 manage.c (man_history, management_set_state),
//! init.c (initialization_sequence_completed), ssl_openssl.c (print_details).
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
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

#[derive(Debug)]
pub(super) struct Evidence {
    role: u8,
    released: Option<u64>,
    last_log: u64,
    last_state: u64,
    connected: Option<u64>,
    tls: Option<u64>,
    aes: Option<u64>,
    failed: bool,
}

impl Evidence {
    pub(super) fn new(role: u8) -> io::Result<Self> {
        if !(1..=2).contains(&role) {
            return Err(invalid("invalid observation role"));
        }
        Ok(Self {
            role,
            released: None,
            last_log: 0,
            last_state: 0,
            connected: None,
            tls: None,
            aes: None,
            failed: false,
        })
    }

    fn fail<T>(&mut self, reason: &'static str) -> io::Result<T> {
        self.failed = true;
        self.connected = None;
        self.tls = None;
        self.aes = None;
        Err(invalid(reason))
    }

    pub(super) fn release(&mut self, now: u64) -> io::Result<()> {
        if self.failed || self.released.is_some() || now == 0 {
            return self.fail("observation session cannot be reused");
        }
        self.released = Some(now);
        Ok(())
    }

    fn current(&self, time: u64, now: u64) -> bool {
        self.released.is_some_and(|start| time >= start) && time <= now
    }

    fn log_refusal_diagnostic(
        &self,
        category: &'static str,
        time: u64,
        now: u64,
        flags: &str,
        tls13_format: bool,
        aes256_format: bool,
    ) -> String {
        // Capture AVANT fail() : les preuves de négociation sont effacées sur
        // refus. Ne jamais exporter le texte natif, les certificats ou les clés.
        format!(
            "LAB_ONLY log_refused=true category={category} event_epoch={time} previous_epoch={} observed_epoch={now} release_epoch={} release_set={} before_release={} future_event={} out_of_order={} invalid_flags={} invalid_flag_byte={} tls13_format={tls13_format} previous_tls_epoch={} tls_seen={} aes256_format={aes256_format} previous_aes_epoch={} aes_seen={}",
            self.last_log,
            self.released.unwrap_or(0),
            self.released.is_some(),
            self.released.is_some_and(|start| time < start),
            time > now,
            time < self.last_log,
            !flags.bytes().all(|b| b"IFNWD".contains(&b)),
            flags.bytes().find(|b| !b"IFNWD".contains(b)).map_or(0, u16::from),
            self.tls.unwrap_or(0),
            self.tls.is_some(),
            self.aes.unwrap_or(0),
            self.aes.is_some(),
        )
    }

    fn log(&mut self, frame: &str, now: u64) -> io::Result<()> {
        let mut fields = frame.splitn(3, ',');
        let time = timestamp(fields.next().unwrap_or(""))?;
        let flags = fields.next().ok_or_else(|| invalid("missing log flags"))?;
        let message = fields
            .next()
            .ok_or_else(|| invalid("missing log message"))?;
        let tls13_format = message.starts_with("Control Channel: TLSv1.3, cipher ");
        let aes256_format = message
            .strip_prefix("Data Channel: cipher 'AES-256-GCM'")
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(", "));
        if !flags.bytes().all(|b| b"IFNWD".contains(&b)) || time < self.last_log || time > now {
            eprintln!("LAB_ONLY log_chronology_refused=true event_epoch={time} previous_epoch={} observed_epoch={now} invalid_flags={}",
                self.last_log, !flags.bytes().all(|b| b"IFNWD".contains(&b)));
            eprintln!(
                "{}",
                self.log_refusal_diagnostic(
                    "chronology",
                    time,
                    now,
                    flags,
                    tls13_format,
                    aes256_format
                )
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
        // Un dump d'options ou une ligne contenant seulement les bons mots
        // n'est pas une preuve de négociation. Seuls les messages natifs exacts.
        if message.starts_with("Control Channel:") {
            if !self.current(time, now) || !tls13_format || self.tls.is_some() {
                eprintln!(
                    "{}",
                    self.log_refusal_diagnostic(
                        "tls",
                        time,
                        now,
                        flags,
                        tls13_format,
                        aes256_format
                    )
                );
                return self.fail("TLS session changed or unavailable");
            }
            self.tls = Some(time);
        }
        if let Some(suffix) = message.strip_prefix("Data Channel: cipher 'AES-256-GCM'") {
            if !self.current(time, now)
                || self.tls.is_none_or(|tls| tls > time)
                || !(suffix.is_empty() || suffix.starts_with(", "))
                || self.aes.is_some()
            {
                eprintln!(
                    "{}",
                    self.log_refusal_diagnostic(
                        "data",
                        time,
                        now,
                        flags,
                        tls13_format,
                        aes256_format
                    )
                );
                return self.fail("data channel session changed or unavailable");
            }
            self.aes = Some(time);
        } else if message.starts_with("Data Channel:") {
            eprintln!(
                "{}",
                self.log_refusal_diagnostic(
                    "cipher",
                    time,
                    now,
                    flags,
                    tls13_format,
                    aes256_format
                )
            );
            return self.fail("unexpected negotiated data cipher");
        }
        self.last_log = time;
        Ok(())
    }

    fn state(&mut self, frame: &str, now: u64) -> io::Result<State> {
        if !frame.is_ascii() {
            return self.fail("non ASCII state metadata");
        }
        let fields: Vec<_> = frame.split(',').collect();
        if !(3..=9).contains(&fields.len()) {
            return self.fail("invalid state field count");
        }
        let time = timestamp(fields[0])?;
        if time < self.last_state || time > now {
            return self.fail("invalid state chronology");
        }
        self.last_state = time;
        if fields
            .get(3)
            .is_some_and(|ip| !ip.is_empty() && *ip != format!("10.253.125.{}", self.role))
        {
            return self.fail("unexpected management tunnel address");
        }
        if fields[1] == "CONNECTED" {
            if fields[2] != "SUCCESS" {
                return self.fail(match fields[2] {
                    "ERROR" => "backend CONNECTED with initialization errors",
                    "ROUTE_ERROR" => "backend CONNECTED with route errors",
                    _ => "backend CONNECTED without SUCCESS",
                });
            }
            if !self.current(time, now) || self.connected.is_some_and(|previous| previous != time) {
                return self.fail("CONNECTED belongs to a different session");
            }
            self.connected = Some(time);
            return Ok(State::Connected);
        }
        if self.connected.is_some()
            || matches!(fields[1], "RECONNECTING" | "EXITING")
            || !matches!(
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
            )
        {
            return self.fail("backend state lost, restarted or unknown");
        }
        Ok(State::Pending)
    }

    pub(super) fn ready(&self) -> bool {
        !self.failed
            && self
                .connected
                .zip(self.tls)
                .is_some_and(|(state, tls)| state >= tls)
            && self.aes.is_some()
    }

    pub(super) fn diagnostic(&self) -> String {
        // Métadonnées numériques/catégories seulement ; aucun texte backend.
        format!(
            "state_connected={} state_epoch={} tls13={} tls_epoch={} aes256gcm={} aes_epoch={}",
            self.connected.is_some(),
            self.connected.unwrap_or(0),
            self.tls.is_some(),
            self.tls.unwrap_or(0),
            self.aes.is_some(),
            self.aes.unwrap_or(0),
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
}

impl Channel {
    pub(super) fn new(stream: TcpStream, role: u8) -> io::Result<Self> {
        Ok(Self {
            input: BufReader::new(stream),
            evidence: Evidence::new(role)?,
        })
    }

    pub(super) fn stream(&self) -> &TcpStream {
        self.input.get_ref()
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
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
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
            let text = String::from_utf8_lossy(&bytes);
            if let Some(log) = text.strip_prefix(">LOG:") {
                self.evidence.log(log, now()?)?;
            } else if let Some(observed) = text.strip_prefix(">STATE:") {
                self.evidence.state(observed, now()?)?;
            } else if bytes.is_ascii() && text == command.response() {
                if matches!(command, Command::State) && state.is_none() {
                    return Err(invalid("missing state response"));
                }
                return Ok(state);
            } else if matches!(command, Command::State) && !text.starts_with('>') && state.is_none()
            {
                state = Some(self.evidence.state(&text, now()?)?);
            } else {
                return Err(invalid("unexpected management response"));
            }
        }
        Err(invalid("management frame bound exceeded"))
    }
}

#[cfg(test)]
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
        evidence.release(100).unwrap();
        evidence
    }

    #[test]
    fn refusal_diagnostics_separate_stale_shape_duplicate_and_chronology_without_backend_text() {
        let mut proof = evidence();
        let stale = proof.log_refusal_diagnostic("tls", 99, 104, "I", true, false);
        assert!(
            stale.contains("event_epoch=99 previous_epoch=0 observed_epoch=104 release_epoch=100")
        );
        assert!(stale.contains(
            "release_set=true before_release=true future_event=false out_of_order=false"
        ));
        assert!(stale.contains("tls13_format=true previous_tls_epoch=0 tls_seen=false"));
        assert!(proof.log(&TLS.replace("101,", "99,"), 104).is_err());
        assert!(!proof.ready());

        let mut proof = evidence();
        let shape = proof.log_refusal_diagnostic("tls", 101, 104, "I", false, false);
        assert!(shape.contains("before_release=false"));
        assert!(shape.contains("tls13_format=false previous_tls_epoch=0 tls_seen=false"));
        assert!(proof
            .log("101,I,Control Channel: private backend text", 104)
            .is_err());

        let mut proof = evidence();
        proof.log(TLS, 104).unwrap();
        let duplicate = proof.log_refusal_diagnostic("tls", 102, 104, "I", true, false);
        assert!(duplicate.contains("tls13_format=true previous_tls_epoch=101 tls_seen=true"));
        assert!(proof.log(&TLS.replace("101,", "102,"), 104).is_err());
        assert!(proof.tls.is_none());

        let mut proof = evidence();
        proof.log("102,I,private backend text", 104).unwrap();
        let chronology = proof.log_refusal_diagnostic("chronology", 101, 100, "X", true, false);
        assert!(chronology.contains(
            "future_event=true out_of_order=true invalid_flags=true invalid_flag_byte=88"
        ));
        assert!(proof.log("101,X,private backend text", 100).is_err());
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

    #[test]
    fn notifications_survive_more_than_one_hundred_lines_before_connected() {
        let mut proof = evidence();
        proof.log(TLS, 104).unwrap();
        proof.log(AES, 104).unwrap();
        // Reproduction de l'éviction possible pendant le DHCP : les preuves
        // vivent dans cette session, indépendamment du cache circulaire backend.
        for _ in 0..150 {
            proof.log("102,I,MANAGEMENT: CMD 'state'", 104).unwrap();
        }
        assert!(!proof.ready());
        proof.state(CONNECTED, 104).unwrap();
        assert!(proof.ready());
        assert_eq!(proof.tls, Some(101));
        assert_eq!(proof.aes, Some(102));
        proof.state(CONNECTED, 150).unwrap();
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
            proof.log(line, 104).unwrap();
        }
        proof.state(CONNECTED, 104).unwrap();
        assert!(!proof.ready());
        assert!(proof.tls.is_none());
        assert!(proof.aes.is_none());
    }

    #[test]
    fn stale_future_out_of_order_and_malformed_timestamps_are_refused() {
        for frame in [
            TLS.replace("101,", "99,"),
            TLS.replace("101,", "105,"),
            TLS.replace("101,", "0,"),
            TLS.replace("101,", "+101,"),
            TLS.replace("101,", "18446744073709551616,"),
        ] {
            assert!(evidence().log(&frame, 104).is_err(), "{frame}");
        }
        let mut proof = evidence();
        proof.log("102,I,informational", 104).unwrap();
        assert!(proof.log(TLS, 104).is_err());
        for frame in [
            CONNECTED.replace("103,", "99,"),
            CONNECTED.replace("103,", "105,"),
        ] {
            assert!(evidence().state(&frame, 104).is_err());
        }
        let mut proof = evidence();
        proof.state("104,WAIT,,,", 104).unwrap();
        assert!(proof.state(CONNECTED, 104).is_err());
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
            proof.log(TLS, 104).unwrap();
            proof.log(AES, 104).unwrap();
            assert!(proof.state(state, 104).is_err());
            assert!(!proof.ready());
            assert!(proof.release(104).is_err());
            assert!(proof.tls.is_none());
        }
        let mut proof = evidence();
        proof.log(TLS, 104).unwrap();
        proof.log(AES, 104).unwrap();
        proof.state(CONNECTED, 104).unwrap();
        assert!(proof.state("104,CONNECTED,SUCCESS,", 104).is_err());
        assert!(!proof.ready());
        let mut proof = evidence();
        proof.log(TLS, 104).unwrap();
        assert!(proof.log(TLS, 104).is_err()); // Second handshake, même seconde.
    }

    #[test]
    fn missing_address_is_not_filled_in_and_other_roles_are_refused() {
        assert!(evidence().state(CONNECTED, 104).is_ok());
        assert!(evidence()
            .state("103,CONNECTED,SUCCESS,10.253.125.1", 104)
            .is_ok());
        for frame in [
            "103,CONNECTED,SUCCESS,10.253.125.2",
            "103,UNKNOWN,SUCCESS,",
            "103,CONNECTED,success,",
            "103,CONNECTED,SUCCÈS,",
        ] {
            assert!(evidence().state(frame, 104).is_err());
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
                proof.log(TLS, 104).unwrap();
            }
            assert!(proof.log(frame, 104).is_err(), "{frame}");
            assert!(!proof.ready());
        }
        assert!(evidence().log(AES, 104).is_err());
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
        channel.evidence.release(100).unwrap();
        // ACK et notifications partagent un paquet ; le tampon reste détenu.
        write!(
            server,
            "SUCCESS: hold release succeeded\r\n>LOG:{TLS}\r\n>LOG:{AES}\r\n\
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
        channel.evidence.release(100).unwrap();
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
            channel.evidence.release(100).unwrap();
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
        channel.evidence.release(100).unwrap();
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
