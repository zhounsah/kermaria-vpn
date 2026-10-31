//! LAB_ONLY: état réel du moteur, exposé sur loopback et borné à une organisation.
use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

use axum::{
    extract::{Query, State as AxumState},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::{Policy, ServerError, State};

/// Jeton séparé de l'API publique ; une instance ne sert qu'une organisation.
pub struct StatusConfig {
    pub organization_id: String,
    pub token: String,
    pub port: u16,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PortStatus {
    id: u32,
    state: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HubStatus {
    id: String,
    ports: Vec<PortStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionStatus {
    hub_id: String,
    port_id: u32,
    state: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    version: u16,
    mode: &'static str,
    organization: String,
    engine_state: &'static str,
    hubs: Vec<HubStatus>,
    sessions: Vec<SessionStatus>,
}

#[derive(Deserialize)]
struct StatusQuery {
    organization: String,
}

struct StatusState {
    organization_id: String,
    token: String,
    engine: Arc<Mutex<State>>,
}

pub struct StatusService {
    state: Arc<StatusState>,
    port: u16,
}

impl StatusService {
    pub(crate) fn new(
        config: StatusConfig,
        policy: Policy,
        engine: Arc<Mutex<State>>,
    ) -> Result<Self, ServerError> {
        if !super::valid_id(&config.organization_id)
            || !policy
                .bindings
                .iter()
                .any(|binding| binding.organization_id == config.organization_id)
            || !(32..=256).contains(&config.token.len())
            || !config.token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(ServerError::InvalidPolicy);
        }
        Ok(Self {
            state: Arc::new(StatusState {
                organization_id: config.organization_id,
                token: config.token,
                engine,
            }),
            port: config.port,
        })
    }

    pub async fn bind(&self) -> io::Result<TcpListener> {
        TcpListener::bind((Ipv4Addr::LOCALHOST, self.port)).await
    }

    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        if !listener.local_addr()?.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "status LAB_ONLY exige loopback",
            ));
        }
        let app = Router::new()
            .route("/internal/v1/status", get(status))
            .with_state(self.state);
        axum::serve(listener, app).await
    }
}

async fn status(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<Snapshot>, StatusCode> {
    let candidate = headers
        .get(AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
        .unwrap_or("");
    if candidate
        .as_bytes()
        .ct_eq(source.token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if super::unix_now()
        .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut hubs: BTreeMap<String, Vec<PortStatus>> = BTreeMap::new();
    for binding in &engine.policy.bindings {
        if binding.organization_id == source.organization_id {
            let connected = engine.sessions.contains_key(&(
                binding.organization_id.clone(),
                binding.hub_id.clone(),
                binding.port_id,
            ));
            hubs.entry(binding.hub_id.clone())
                .or_default()
                .push(PortStatus {
                    id: binding.port_id,
                    state: if connected {
                        "connected"
                    } else {
                        "disconnected"
                    },
                });
        }
    }
    let hubs = hubs
        .into_iter()
        .map(|(id, mut ports)| {
            ports.sort_by_key(|port| port.id);
            HubStatus { id, ports }
        })
        .collect();
    let sessions = engine
        .sessions
        .keys()
        .filter(|(organization, _, _)| organization == &source.organization_id)
        .map(|(_, hub_id, port_id)| SessionStatus {
            hub_id: hub_id.clone(),
            port_id: *port_id,
            state: "connected",
        })
        .collect();
    Ok(Json(Snapshot {
        version: 1,
        mode: "LAB_ONLY",
        organization: source.organization_id.clone(),
        engine_state: "available",
        hubs,
        sessions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Binding, Rule};
    use std::time::Instant;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };

    async fn request(address: std::net::SocketAddr, token: &str, organization: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let message = format!(
            "GET /internal/v1/status?organization={organization} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn status_is_authenticated_and_scoped_to_one_organization() {
        let policy = Policy {
            version: 2,
            lab_only: true,
            organization_id: "org-a".into(),
            revision: 1,
            issued_at: 1,
            expires_at: u64::MAX,
            revoked_subjects: vec![],
            max_sessions: 2,
            queue_capacity: 2,
            bindings: vec![
                Binding {
                    certificate_der: vec![1],
                    organization_id: "org-a".into(),
                    hub_id: "hub".into(),
                    port_id: 1,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 1],
                },
                Binding {
                    certificate_der: vec![2],
                    organization_id: "org-b".into(),
                    hub_id: "private".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                },
            ],
            rules: Vec::<Rule>::new(),
        };
        let mut sessions = BTreeMap::new();
        let (sender, _receiver) = mpsc::channel(1);
        sessions.insert(("org-a".into(), "hub".into(), 1), sender);
        let engine = Arc::new(Mutex::new(State {
            fabric: crate::Fabric::new(2),
            sessions,
            start: Instant::now(),
            epoch: 0,
            policy: policy.clone(),
        }));
        let service = StatusService::new(
            StatusConfig {
                organization_id: "org-a".into(),
                token: "a".repeat(32),
                port: 0,
            },
            policy,
            engine,
        )
        .unwrap();
        let listener = service.bind().await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(service.serve(listener));
        assert!(request(address, "wrong", "org-a")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(address, &"a".repeat(32), "org-b")
            .await
            .starts_with("HTTP/1.1 403"));
        let response = request(address, &"a".repeat(32), "org-a").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(snapshot["version"], 1);
        assert_eq!(snapshot["organization"], "org-a");
        assert_eq!(snapshot["sessions"][0]["portId"], 1);
        assert_eq!(snapshot["hubs"][0]["ports"][0]["state"], "connected");
        assert!(!response.contains("org-b"));
        assert!(!response.contains("private"));
        task.abort();
    }
}
