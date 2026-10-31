//! LAB_ONLY helper processes. Text protocol over inherited local pipes only.
use std::io::{self, BufRead, Write};

fn main() {
    let role = std::env::args().nth(1).expect("LAB_ONLY role");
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
            ("ACCESS", ["FENCE", node]) => {
                match *node {
                    "A" => isolated[0] = true,
                    "B" => isolated[1] = true,
                    _ => panic!("node"),
                }
                format!("FENCED {node}")
            }
            ("ACCESS", ["ENABLE", node, term]) => {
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
