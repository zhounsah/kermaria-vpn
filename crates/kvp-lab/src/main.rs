//! LAB_ONLY: interactive in-memory switch. This program never opens a NIC.
use kvp_switch::{Fabric, Hub, Limits, Port, PortKind};
use std::io::{self, BufRead};

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut result = [0; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        result[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(result)
}
fn ethernet(src: [u8; 6], dst: [u8; 6], ether_type: u16) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
    frame
}
fn help() {
    println!("LAB_ONLY — commandes : hub create ORGANISATION HUB | hub use ORGANISATION HUB | port add ID VLAN | allow SOURCE DESTINATION | send ID MAC_SOURCE MAC_DESTINATION | show fdb | show stats | scenario | quit");
    println!("Les ports sont en mémoire, les règles ACL sont refusées par défaut. Exemple MAC : 02:00:00:00:00:01");
}
fn scenario() -> Result<(), String> {
    let mut h = Hub::new(Limits::default());
    for id in [1, 2] {
        h.attach_port(id, Port::access(PortKind::Client, 10))
            .map_err(|e| format!("{e:?}"))?;
    }
    h.allow(1, 2).map_err(|e| format!("{e:?}"))?;
    h.allow(2, 1).map_err(|e| format!("{e:?}"))?;
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let arp = h
        .forward(1, &ethernet(a, [255; 6], 0x0806), 0)
        .map_err(|e| format!("{e:?}"))?;
    let response = h
        .forward(2, &ethernet(b, a, 0x0806), 1)
        .map_err(|e| format!("{e:?}"))?;
    let ping = h
        .forward(1, &ethernet(a, b, 0x0800), 2)
        .map_err(|e| format!("{e:?}"))?;
    if arp.len() != 1 || response.len() != 1 || ping.len() != 1 || ping[0].port != 2 {
        return Err("Distribution inattendue".into());
    }
    println!("LAB_ONLY : diffusion ARP simulée, réponse ARP simulée et trame IPv4 simulant un ping : distribution réussie. Aucun moteur IP/ICMP n'est exécuté.");
    println!("FDB : {:?}", h.fdb());
    Ok(())
}
fn main() {
    help();
    let mut fabric = Fabric::new(128);
    let mut current: Option<(String, String)> = None;
    let mut tick = 0u64;
    for line in io::stdin().lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                eprintln!("Erreur d'entrée : {error}");
                break;
            }
        };
        let args: Vec<_> = line.split_whitespace().collect();
        match args.as_slice() {
            [] => {}
            ["quit"] | ["exit"] => break,
            ["help"] => help(),
            ["hub", "create", org, hub] => {
                match fabric.create_hub(org, org, hub, Limits::default()) {
                    Ok(()) => {
                        current = Some(((*org).into(), (*hub).into()));
                        println!("LAB_ONLY : hub {org}/{hub} créé en mémoire.");
                    }
                    Err(error) => eprintln!("Création refusée : {error:?}"),
                }
            }
            ["hub", "use", org, hub] => match fabric.hub(org, org, hub) {
                Ok(_) => {
                    current = Some(((*org).into(), (*hub).into()));
                    println!("LAB_ONLY : hub {org}/{hub} sélectionné.");
                }
                Err(error) => eprintln!("Sélection refusée : {error:?}"),
            },
            ["scenario"] => {
                if let Err(error) = scenario() {
                    eprintln!("Échec du scénario : {error}");
                }
            }
            ["port", "add", id, vlan] => match (&current, id.parse(), vlan.parse()) {
                (Some((org, hub)), Ok(id), Ok(vlan)) => match fabric.hub_mut(org, org, hub) {
                    Ok(h) => println!(
                        "Résultat : {:?}",
                        h.attach_port(id, Port::access(PortKind::Client, vlan))
                    ),
                    Err(e) => eprintln!("Hub inaccessible : {e:?}"),
                },
                _ => eprintln!("Créez un hub et indiquez un ID et un VLAN numériques."),
            },
            ["allow", source, destination] => match (&current, source.parse(), destination.parse())
            {
                (Some((org, hub)), Ok(source), Ok(destination)) => {
                    match fabric.hub_mut(org, org, hub) {
                        Ok(h) => println!("Résultat : {:?}", h.allow(source, destination)),
                        Err(e) => eprintln!("Hub inaccessible : {e:?}"),
                    }
                }
                _ => eprintln!("Hub ou ports invalides."),
            },
            ["send", id, source, destination] => match (
                &current,
                id.parse(),
                parse_mac(source),
                parse_mac(destination),
            ) {
                (Some((org, hub)), Ok(id), Some(source), Some(destination)) => {
                    match fabric.hub_mut(org, org, hub) {
                        Ok(h) => {
                            tick = tick.saturating_add(1);
                            let f = ethernet(source, destination, 0x0800);
                            match h.forward(id, &f, tick) {
                                Ok(deliveries) => println!(
                                    "Ports destinataires : {:?}",
                                    deliveries.iter().map(|d| d.port).collect::<Vec<_>>()
                                ),
                                Err(e) => eprintln!("Trame refusée : {e:?}"),
                            }
                        }
                        Err(e) => eprintln!("Hub inaccessible : {e:?}"),
                    }
                }
                _ => eprintln!("Hub, port ou adresses MAC invalides."),
            },
            ["show", "fdb"] => match &current {
                Some((org, hub)) => match fabric.hub(org, org, hub) {
                    Ok(h) => println!("{:?}", h.fdb()),
                    Err(e) => eprintln!("Hub inaccessible : {e:?}"),
                },
                None => eprintln!("Aucun hub."),
            },
            ["show", "stats"] => match &current {
                Some((org, hub)) => match fabric.hub(org, org, hub) {
                    Ok(h) => println!("{:?}", h.stats()),
                    Err(e) => eprintln!("Hub inaccessible : {e:?}"),
                },
                None => eprintln!("Aucun hub."),
            },
            _ => eprintln!("Commande inconnue. Tapez help."),
        }
    }
}
