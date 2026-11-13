//! Banc local opt-in, aucun endpoint distant et aucune admission VPN.
#[cfg(target_os = "linux")]
fn main() {
    use kvp_server::global_resource_owner_lab::{
        GlobalResourceOwner, Reservation, ResourceRequest,
    };
    use std::{
        collections::BTreeMap,
        io::{self, BufRead, Read, Write},
    };
    let emit = |value: serde_json::Value| -> io::Result<()> {
        println!("{value}");
        io::stdout().flush()
    };
    let result = (|| -> io::Result<()> {
        let mut owner = GlobalResourceOwner::open()?;
        let mut reservations: BTreeMap<String, Reservation> = BTreeMap::new();
        emit(serde_json::json!({"event":"owner_open","mode":"LAB_ONLY",
            "scope":"private_network_namespace","activation":"unavailable"}))?;
        let mut input = io::stdin().lock();
        loop {
            let mut line = Vec::new();
            (&mut input).take(4097).read_until(b'\n', &mut line)?;
            if line.is_empty() {
                break;
            }
            if line.len() > 4096 || !line.ends_with(b"\n") {
                return Err(io::Error::other("invalid_command"));
            }
            let line = std::str::from_utf8(&line).map_err(io::Error::other)?;
            let words: Vec<_> = line.split_whitespace().collect();
            let outcome = match words.as_slice() {
                ["reserve", org, provider, generation, interface, routes] => {
                    if reservations.contains_key(*interface) {
                        Err(io::Error::other("duplicate_interface"))
                    } else {
                        owner
                            .reserve(ResourceRequest {
                                organization: (*org).into(),
                                provider: (*provider).into(),
                                generation: (*generation).into(),
                                interface: (*interface).into(),
                                routes: routes.split(',').map(str::to_owned).collect(),
                                dns: vec![],
                            })
                            .map(|reservation| {
                                reservations.insert((*interface).into(), reservation);
                            })
                    }
                }
                ["release", interface] => match reservations.get(*interface) {
                    Some(reservation) => owner.release(reservation).map(|()| {
                        reservations.remove(*interface);
                    }),
                    None => Err(io::Error::other("unknown_reservation")),
                },
                ["verify"] => owner.verify(),
                ["finish"] => {
                    let outcome = owner.finish();
                    if outcome.is_ok() {
                        emit(
                            serde_json::json!({"event":"finish","result":"ok","activation":"unavailable"}),
                        )?;
                        return Ok(());
                    }
                    outcome
                }
                _ => Err(io::Error::other("invalid_command")),
            };
            emit(match outcome {
                Ok(()) => {
                    serde_json::json!({"event":words[0],"result":"ok","activation":"unavailable"})
                }
                Err(error) => serde_json::json!({"event":words.first(),"result":"refused",
                    "reason":error.to_string(),"activation":"unavailable"}),
            })?;
        }
        // EOF conserve le témoin, même après release de tous les TUN.
        Ok(())
    })();
    if let Err(error) = result {
        let _ = emit(
            serde_json::json!({"event":"owner_refused","reason":error.to_string(),"activation":"unavailable"}),
        );
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("LAB_ONLY : propriétaire global Linux indisponible");
    std::process::exit(1);
}
