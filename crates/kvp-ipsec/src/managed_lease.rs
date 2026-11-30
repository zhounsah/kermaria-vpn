//! Bounded local IPC: one request per invocation, no certificate or profile output.
use kvp_ipsec::strongswan::{Ikev2LeaseProfile, StrongSwan};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    io::{self, Read, Write},
    net::Ipv4Addr,
    path::PathBuf,
};

const MAX_REQUEST: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    operation: Operation,
    protocol: Option<Protocol>,
    lease_id: Option<String>,
    profile: Option<Profile>,
    generation: Option<u64>,
    duration_ms: Option<u32>,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Stage,
    Observe,
    Close,
    Arm,
    Disarm,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Protocol {
    Ikev2,
    L2tpIpsec,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile {
    server_endpoint: Ipv4Addr,
    peer_endpoint: Ipv4Addr,
    client_address: Ipv4Addr,
    server_identity: String,
    peer_identity: String,
    server_certificate_hex: String,
    peer_certificate_hex: String,
    server_certificate_sha256: String,
    peer_certificate_sha256: String,
    protected_prefixes: Vec<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ike_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inbound_spi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outbound_spi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
}
fn empty(state: &'static str) -> Response {
    Response {
        state,
        ike_id: None,
        request_id: None,
        inbound_spi: None,
        outbound_spi: None,
        generation: None,
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    if s.len() < 64 || s.len() > 32768 || s.len() % 2 != 0 {
        return Err("invalid certificate encoding");
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let h = (p[0] as char)
                .to_digit(16)
                .ok_or("invalid certificate encoding")?;
            let l = (p[1] as char)
                .to_digit(16)
                .ok_or("invalid certificate encoding")?;
            Ok(((h << 4) | l) as u8)
        })
        .collect()
}
fn parse(input: &[u8]) -> Result<Request, &'static str> {
    if input.len() > MAX_REQUEST {
        return Err("request too large");
    }
    let r: Request = serde_json::from_slice(input).map_err(|_| "invalid request")?;
    if let Some(id) = &r.lease_id {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid lease id");
        }
    }
    match r.operation {
        Operation::Close
            if r.lease_id.is_some()
                && r.profile.is_none()
                && r.generation.is_none()
                && r.duration_ms.is_none() =>
        {
            ()
        }
        Operation::Stage | Operation::Observe
            if r.lease_id.is_some()
                && r.profile.is_some()
                && r.protocol.is_some()
                && r.generation.is_none()
                && r.duration_ms.is_none() =>
        {
            ()
        }
        Operation::Arm
            if r.lease_id.is_some()
                && r.profile.is_some()
                && matches!(r.protocol, Some(Protocol::Ikev2))
                && r.generation.is_some_and(|g| g > 0)
                && r.duration_ms.is_some_and(|d| (1..=120_000).contains(&d)) =>
        {
            ()
        }
        Operation::Disarm
            if r.lease_id.is_none()
                && r.profile.is_none()
                && matches!(r.protocol, Some(Protocol::Ikev2))
                && r.generation.is_some_and(|g| g > 0)
                && r.duration_ms.is_none() =>
        {
            ()
        }
        _ => return Err("invalid operation parameters"),
    }
    Ok(r)
}

fn execute(backend: &StrongSwan, request: Request) -> Result<Response, Box<dyn Error>> {
    if matches!(request.operation, Operation::Disarm) {
        let generation = request.generation.ok_or("missing generation")?;
        backend.disarm_ikev2_lease(generation)?;
        return Ok(Response {
            generation: Some(generation),
            ..empty("disarmed")
        });
    }
    let lease_id = request.lease_id.as_deref().ok_or("missing lease id")?;
    if matches!(request.operation, Operation::Close) {
        // A protocol-scoped close never withdraws the other connection; ID-only close covers both.
        match request.protocol {
            Some(Protocol::Ikev2) => backend.close_ikev2_lease(lease_id)?,
            Some(Protocol::L2tpIpsec) => backend.close_l2tp_lease(lease_id)?,
            None => {
                backend.close_l2tp_lease(lease_id)?;
                backend.close_ikev2_lease(lease_id)?;
            }
        }
        return Ok(empty("closed"));
    }
    let p = request.profile.ok_or("missing profile")?;
    let server = decode_hex(&p.server_certificate_hex)?;
    let peer = decode_hex(&p.peer_certificate_hex)?;
    let lease = Ikev2LeaseProfile {
        lease_id,
        server_endpoint: p.server_endpoint,
        peer_endpoint: p.peer_endpoint,
        client_address: p.client_address,
        server_identity: &p.server_identity,
        peer_identity: &p.peer_identity,
        server_certificate: &server,
        peer_certificate: &peer,
        server_certificate_sha256: &p.server_certificate_sha256,
        peer_certificate_sha256: &p.peer_certificate_sha256,
        protected_prefixes: &p.protected_prefixes,
    };
    let protocol = request.protocol.ok_or("missing protocol")?;
    match request.operation {
        Operation::Stage => {
            match protocol {
                Protocol::Ikev2 => {
                    backend.stage_ikev2_lease(&lease)?;
                }
                Protocol::L2tpIpsec => backend.stage_l2tp_lease(&lease)?,
            }
            Ok(empty("staged"))
        }
        Operation::Observe => {
            let association = match protocol {
                Protocol::Ikev2 => backend.observe_ikev2_lease(&lease)?,
                Protocol::L2tpIpsec => backend.observe_l2tp_lease(&lease)?,
            };
            Ok(match association {
                None => empty("waiting"),
                Some(a) => Response {
                    state: "established",
                    ike_id: Some(a.ike_id),
                    request_id: Some(a.request_id),
                    inbound_spi: Some(a.inbound_spi),
                    outbound_spi: Some(a.outbound_spi),
                    generation: None,
                },
            })
        }
        Operation::Arm => {
            let generation = request.generation.ok_or("missing generation")?;
            backend.arm_ikev2_lease(
                &lease,
                generation,
                request.duration_ms.ok_or("missing duration")?,
            )?;
            Ok(Response {
                generation: Some(generation),
                ..empty("armed")
            })
        }
        Operation::Close | Operation::Disarm => unreachable!(),
    }
}

pub(super) fn run(uri: &str) -> Result<(), Box<dyn Error>> {
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut input)?;
    let request = parse(&input)?;
    let backend = StrongSwan {
        swanctl: PathBuf::new(),
        uri: uri.to_owned(),
    };
    let response = execute(&backend, request)?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &response)?;
    writeln!(stdout)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_input_and_shape() {
        assert!(
            parse(br#"{"operation":"close","leaseId":"00112233445566778899aabbccddeeff"}"#).is_ok()
        );
        assert!(parse(br#"{"operation":"close","protocol":"l2tp_ipsec","leaseId":"00112233445566778899aabbccddeeff"}"#).is_ok());
        assert!(parse(br#"{"operation":"stage","protocol":"ikev2","leaseId":"00112233445566778899aabbccddeeff"}"#).is_err());
        assert!(parse(br#"{"operation":"close","leaseId":"bad"}"#).is_err());
        assert!(parse(
            br#"{"operation":"close","leaseId":"00112233445566778899aabbccddeeff","extra":1}"#
        )
        .is_err());
        assert!(parse(&vec![b' '; MAX_REQUEST + 1]).is_err());
        assert!(decode_hex("aa").is_err());
        assert!(decode_hex(&"gg".repeat(32)).is_err());
        assert_eq!(decode_hex(&"aF".repeat(32)).unwrap(), vec![0xaf; 32]);
        assert_eq!(
            serde_json::to_string(&empty("waiting")).unwrap(),
            "{\"state\":\"waiting\"}"
        );
        let profile = serde_json::json!({
            "serverEndpoint":"192.168.1.1", "peerEndpoint":"192.168.1.2", "clientAddress":"10.8.0.2",
            "serverIdentity":"server.example", "peerIdentity":"peer.example",
            "serverCertificateHex":"30".repeat(32), "peerCertificateHex":"31".repeat(32),
            "serverCertificateSha256":"aa".repeat(32), "peerCertificateSha256":"bb".repeat(32),
            "protectedPrefixes":["10.8.1.0/24"]
        });
        for protocol in ["ikev2", "l2tp_ipsec"] {
            let req = serde_json::json!({"operation":"stage", "protocol":protocol,
                "leaseId":"00112233445566778899aabbccddeeff", "profile":profile});
            assert!(parse(&serde_json::to_vec(&req).unwrap()).is_ok());
        }
        let arm = serde_json::json!({"operation":"arm", "protocol":"ikev2",
            "leaseId":"00112233445566778899aabbccddeeff", "profile":profile,
            "generation":1, "durationMs":120000});
        assert!(parse(&serde_json::to_vec(&arm).unwrap()).is_ok());
        for (key, value) in [
            ("generation", serde_json::json!(0)),
            ("generation", serde_json::json!(-1)),
            ("durationMs", serde_json::json!(0)),
            ("durationMs", serde_json::json!(120001)),
            ("protocol", serde_json::json!("l2tp_ipsec")),
            ("profile", serde_json::Value::Null),
        ] {
            let mut invalid = arm.clone();
            invalid[key] = value;
            assert!(parse(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        let disarm = serde_json::json!({"operation":"disarm", "protocol":"ikev2", "generation":1});
        assert!(parse(&serde_json::to_vec(&disarm).unwrap()).is_ok());
        for (key, value) in [
            ("generation", serde_json::json!(0)),
            ("durationMs", serde_json::json!(1)),
            (
                "leaseId",
                serde_json::json!("00112233445566778899aabbccddeeff"),
            ),
            ("profile", profile.clone()),
            ("protocol", serde_json::json!("l2tp_ipsec")),
        ] {
            let mut invalid = disarm.clone();
            invalid[key] = value;
            assert!(parse(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        assert_eq!(
            serde_json::to_value(Response {
                generation: Some(1),
                ..empty("armed")
            })
            .unwrap(),
            serde_json::json!({"state":"armed", "generation":1})
        );
        let established = Response {
            state: "established",
            ike_id: Some(11),
            request_id: Some(93),
            inbound_spi: Some(0x0102abcd),
            outbound_spi: Some(0x89abcdef),
            generation: None,
        };
        assert_eq!(
            serde_json::to_value(established).unwrap(),
            serde_json::json!({
                "state":"established", "ikeId":11, "requestId":93, "inboundSpi":16952269u32, "outboundSpi":2309737967u32
            })
        );
    }
}
