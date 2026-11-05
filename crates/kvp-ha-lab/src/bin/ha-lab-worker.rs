//! LAB_ONLY helper processes. Text protocol over inherited local pipes only.
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};

// LAB_ONLY: exclusive ownership of this file by one witness is assumed.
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

fn main() {
    let role = std::env::args().nth(1).expect("LAB_ONLY role");
    let mut journal = if role == "WITNESS_DURABLE" {
        let path = std::env::args().nth(2).expect("journal path");
        Some(
            OpenOptions::new()
                .read(true)
                .append(true)
                .open(path)
                .expect("existing witness journal"),
        )
    } else {
        None
    };
    let mut vote = match journal.as_mut() {
        Some(file) => load_vote(file).expect("valid witness journal"),
        None => (0, "-".to_owned()),
    };
    let mut owner = "-".to_owned();
    let mut epoch = 0_u64;
    let mut isolated = [false; 2];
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
            ("ACCESS", ["FENCE", node]) => {
                match *node {
                    "A" => isolated[0] = true,
                    "B" => isolated[1] = true,
                    _ => panic!("node"),
                }
                format!("FENCED {node}")
            }
            ("ACCESS", ["ENABLE", node, term])
                if matches!(*node, "A" | "B")
                    && term.parse::<u64>().is_ok_and(|t| t > epoch)
                    && (owner == "-"
                        || (owner == "A" && isolated[0])
                        || (owner == "B" && isolated[1])) =>
            {
                owner = (*node).to_owned();
                epoch = term.parse().expect("term");
                match *node {
                    "A" => isolated[0] = false,
                    "B" => isolated[1] = false,
                    _ => panic!("node"),
                }
                format!("ENABLED {node} {epoch}")
            }
            ("ACCESS", ["CHECK", node, term]) => {
                let index = match *node {
                    "A" => 0,
                    "B" => 1,
                    _ => panic!("node"),
                };
                let allowed =
                    !isolated[index] && owner == *node && epoch == term.parse().expect("term");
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
