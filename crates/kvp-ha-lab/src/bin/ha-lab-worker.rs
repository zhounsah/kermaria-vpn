//! LAB_ONLY helper processes. Text protocol over inherited local pipes only.
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};

// Keep the handle for the process lifetime. Refuse a second cooperating owner;
// this is not a defense against replacement or privileged filesystem access.
fn open_exclusive(path: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).append(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
        options.open(path)
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let file = options.open(path)?;
        // SAFETY: flock only reads the valid descriptor and does not retain a pointer.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, options);
        Err(io::Error::other("exclusive journal ownership unsupported"))
    }
}

fn load_vote(file: &mut File) -> io::Result<(u64, String)> {
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let mut vote = (0, "-".to_owned());
    for line in text.lines() {
        let parts: Vec<_> = line.split_whitespace().collect();
        match parts.as_slice() {
            [term, candidate] if matches!(*candidate, "A" | "B") => {
                let term: u64 = term.parse().map_err(|_| io::Error::other("invalid term"))?;
                if term <= vote.0 {
                    return Err(io::Error::other("non-monotonic journal"));
                }
                vote = (term, (*candidate).to_owned());
            }
            _ => return Err(io::Error::other("invalid journal")),
        }
    }
    if !text.is_empty() && !text.ends_with("\n") {
        return Err(io::Error::other("incomplete journal"));
    }
    Ok(vote)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AccessState {
    sequence: u64,
    epoch: u64,
    owner: String,
    isolated: [bool; 2],
}

impl AccessState {
    fn genesis() -> Self {
        Self {
            sequence: 0,
            epoch: 0,
            owner: "-".to_owned(),
            isolated: [false; 2],
        }
    }

    fn line(&self) -> String {
        format!(
            "{} {} {} {} {}\n",
            self.sequence,
            self.epoch,
            self.owner,
            u8::from(self.isolated[0]),
            u8::from(self.isolated[1])
        )
    }

    fn parse_line(line: &str) -> io::Result<Self> {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 5 || !matches!(fields[2], "-" | "A" | "B") {
            return Err(io::Error::other("invalid access record"));
        }
        let number = |field: &str| {
            field
                .parse::<u64>()
                .map_err(|_| io::Error::other("invalid access number"))
        };
        let bit = |field: &str| match field {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(io::Error::other("invalid access bit")),
        };
        let state = Self {
            sequence: number(fields[0])?,
            epoch: number(fields[1])?,
            owner: fields[2].to_owned(),
            isolated: [bit(fields[3])?, bit(fields[4])?],
        };
        if state.line().trim_end() != line {
            return Err(io::Error::other("noncanonical access record"));
        }
        Ok(state)
    }

    fn valid_successor(&self, next: &Self) -> bool {
        if self.sequence.checked_add(1) != Some(next.sequence) {
            return false;
        }
        let fence = next.epoch == self.epoch
            && next.owner == self.owner
            && (0..2).any(|i| {
                !self.isolated[i]
                    && next.isolated[i]
                    && next.isolated[1 - i] == self.isolated[1 - i]
            });
        let enable = next.epoch > self.epoch
            && matches!(next.owner.as_str(), "A" | "B")
            && (self.owner == "-" || self.isolated[usize::from(self.owner == "B")])
            && {
                let i = usize::from(next.owner == "B");
                !next.isolated[i] && next.isolated[1 - i] == self.isolated[1 - i]
            };
        fence || enable
    }
}

struct AccessJournal {
    state: AccessState,
    primary: File,
    guard: File,
}

impl AccessJournal {
    fn open(primary_path: &str, guard_path: &str) -> io::Result<Self> {
        if std::fs::canonicalize(primary_path)? == std::fs::canonicalize(guard_path)? {
            return Err(io::Error::other("access journals must be separate"));
        }
        let mut primary = open_exclusive(primary_path)?;
        let mut guard = open_exclusive(guard_path)?;
        let mut primary_text = String::new();
        let mut guard_text = String::new();
        primary.read_to_string(&mut primary_text)?;
        guard.read_to_string(&mut guard_text)?;
        if primary_text != guard_text || !primary_text.ends_with('\n') {
            return Err(io::Error::other(
                "missing, incomplete or divergent access state",
            ));
        }
        let mut lines = primary_text.lines();
        if lines.next() != Some(AccessState::genesis().line().trim_end()) {
            return Err(io::Error::other("missing access genesis"));
        }
        let mut state = AccessState::genesis();
        for line in lines {
            let next = AccessState::parse_line(line)?;
            if !state.valid_successor(&next) {
                return Err(io::Error::other("invalid access transition"));
            }
            state = next;
        }
        Ok(Self {
            state,
            primary,
            guard,
        })
    }

    fn record(&mut self, next: AccessState) {
        let line = next.line();
        // Any failure terminates the process before acknowledgement. On restart,
        // mismatched journals keep the simulated access point closed.
        self.primary
            .write_all(line.as_bytes())
            .expect("write access journal");
        self.primary.sync_all().expect("sync access journal");
        self.guard
            .write_all(line.as_bytes())
            .expect("write access guard");
        self.guard.sync_all().expect("sync access guard");
        self.state = next;
    }
}

fn main() {
    let role = std::env::args().nth(1).expect("LAB_ONLY role");
    let mut journal = if role == "WITNESS_DURABLE" {
        let path = std::env::args().nth(2).expect("journal path");
        Some(open_exclusive(&path).expect("exclusive existing witness journal"))
    } else {
        None
    };
    let mut vote = match journal.as_mut() {
        Some(file) => load_vote(file).expect("valid witness journal"),
        None => (0, "-".to_owned()),
    };
    let mut access_journal = if role == "ACCESS_DURABLE" {
        let primary = std::env::args().nth(2).expect("access journal path");
        let guard = std::env::args().nth(3).expect("access guard path");
        Some(AccessJournal::open(&primary, &guard).expect("valid access state"))
    } else {
        None
    };
    let initial_access = access_journal
        .as_ref()
        .map_or_else(AccessState::genesis, |j| j.state.clone());
    let mut owner = initial_access.owner;
    let mut epoch = initial_access.epoch;
    let mut isolated = initial_access.isolated;
    // A recovered process never forwards until a fresh, higher epoch is enabled.
    let mut access_live = false;
    let mut running = true;
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("pipe read");
        let parts: Vec<_> = line.split_whitespace().collect();
        let reply = match (role.as_str(), parts.as_slice()) {
            ("A" | "B", ["GRANT", term]) if running => {
                epoch = term.parse().expect("term");
                format!("GRANTED {role} {epoch}")
            }
            ("A" | "B", ["CRASH"]) => {
                running = false;
                format!("CRASHED {role}")
            }
            ("A" | "B", ["RESTORE_STALE", term]) => {
                epoch = term.parse().expect("term");
                format!("RESTORED_CLOSED {role} {epoch}")
            }
            ("A" | "B", ["RESTART"]) => {
                running = true;
                // Deliberately retain a stale epoch to exercise external enforcement.
                format!("RESTARTED_CLOSED {role} {epoch}")
            }
            ("A" | "B", ["STALE_FRAME"]) if running => format!("FRAME {role} {epoch}"),
            ("WITNESS", ["VOTE", candidate, term]) => format!("VOTE WITNESS {candidate} {term}"),
            ("WITNESS_DURABLE", ["VOTE", candidate, term]) if matches!(*candidate, "A" | "B") => {
                match term.parse::<u64>() {
                    Ok(t) if t == vote.0 && *candidate == vote.1 => {
                        format!("VOTE WITNESS {candidate} {t}")
                    }
                    Ok(t) if t > vote.0 => {
                        let file = journal.as_mut().unwrap();
                        // A failed write or sync terminates the process without acknowledging a vote.
                        writeln!(file, "{t} {candidate}").expect("write vote");
                        file.sync_all().expect("sync vote");
                        vote = (t, (*candidate).to_owned());
                        format!("VOTE WITNESS {candidate} {t}")
                    }
                    _ => "DENY VOTE".to_owned(),
                }
            }
            ("ACCESS" | "ACCESS_DURABLE", ["FENCE", node]) if matches!(*node, "A" | "B") => {
                let index = usize::from(*node == "B");
                if !isolated[index] {
                    let mut next = AccessState {
                        sequence: access_journal.as_ref().map_or(0, |j| j.state.sequence),
                        epoch,
                        owner: owner.clone(),
                        isolated,
                    };
                    next.sequence = next
                        .sequence
                        .checked_add(1)
                        .expect("access sequence exhausted");
                    next.isolated[index] = true;
                    if let Some(journal) = access_journal.as_mut() {
                        journal.record(next);
                    }
                }
                if owner == *node {
                    access_live = false;
                }
                match *node {
                    "A" => isolated[0] = true,
                    "B" => isolated[1] = true,
                    _ => unreachable!(),
                }
                format!("FENCED {node}")
            }
            ("ACCESS" | "ACCESS_DURABLE", ["ENABLE", node, term])
                if matches!(*node, "A" | "B")
                    && term.parse::<u64>().is_ok_and(|t| t > epoch)
                    && (owner == "-"
                        || (owner == "A" && isolated[0])
                        || (owner == "B" && isolated[1])) =>
            {
                let new_epoch = term.parse::<u64>().expect("validated epoch");
                let mut next = AccessState {
                    sequence: access_journal.as_ref().map_or(0, |j| j.state.sequence),
                    epoch: new_epoch,
                    owner: (*node).to_owned(),
                    isolated,
                };
                next.sequence = next
                    .sequence
                    .checked_add(1)
                    .expect("access sequence exhausted");
                next.isolated[usize::from(*node == "B")] = false;
                if let Some(journal) = access_journal.as_mut() {
                    journal.record(next);
                }
                owner = (*node).to_owned();
                epoch = new_epoch;
                match *node {
                    "A" => isolated[0] = false,
                    "B" => isolated[1] = false,
                    _ => panic!("node"),
                }
                access_live = true;
                format!("ENABLED {node} {epoch}")
            }
            ("ACCESS" | "ACCESS_DURABLE", ["CHECK", node, term]) if matches!(*node, "A" | "B") => {
                let index = match *node {
                    "A" => 0,
                    "B" => 1,
                    _ => panic!("node"),
                };
                let allowed = access_live
                    && !isolated[index]
                    && owner == *node
                    && term.parse::<u64>() == Ok(epoch);
                format!("{} {node} {term}", if allowed { "ALLOW" } else { "DENY" })
            }
            (_, ["STOP"]) => {
                writeln!(stdout, "STOPPED {role}").unwrap();
                break;
            }
            _ => "ERROR".to_owned(),
        };
        writeln!(stdout, "{reply}").expect("pipe write");
        stdout.flush().expect("pipe flush");
    }
}
