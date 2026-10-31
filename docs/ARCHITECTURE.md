# Architecture de référence

Cette architecture est générique et auto-hébergée. HOME.BZH/SRV-24/25 ne constituent qu'un futur environnement de validation. Les contrats `contracts/v2` qualifient les objets par `organization_id` ; la liste de champs minimale ci-dessous est historique et doit être lue avec ce périmètre v2. Le serveur dérive l'organisation autorisée de l'identité authentifiée, jamais du seul identifiant transmis par un client. Les providers AD, Hyper-V et UniFi sont facultatifs. Voir `docs/PRODUCT_STRATEGY.md`.

## Plan de données
`NIC physique/vNIC ↔ port bridge ↔ Virtual Hub L2 ↔ session authentifiée Kermaria ↔ adaptateur Ethernet virtuel client` ; les routes IP L3 et l'accès IKEv2 s'intègrent via des interfaces routeur distinctes et des ACL.

**Transport** : protocoles sécurisés standards (QUIC/TLS 1.3 recommandé pour transport Kermaria), datagrammes contenant des fragments/trames Ethernet avec identifiants de session et version; validation de taille, flux et association hub. QUIC évite d'inventer la crypto, mais Kermaria reste propriétaire de son format de trames, de la logique session, des hubs et des interfaces.

## Plan de contrôle
Web React -> API ASP.NET Core (gestion) -> service Windows de contrôle -> moteur Rust. Client WinUI -> API locale protégée (named pipes/ACL Windows) -> agent Rust ; gestion centralisée des permissions et politiques avec cache signé limité et expiration.

**Isoler l'API de l'écoute VPN** : panne du front-end Web ou de la base d'administration ne doit pas arrêter les tunnels existants. Une mise à jour de configuration doit être transactionnelle et auditable.

## Structure de monorepo visée
```
crates/
  kvp-protocol/        # messages, versionnement, parsing strict
  kvp-switch/          # table MAC / hubs / VLAN / ports
  kvp-router/          # routage IP et ACL (après L2)
  kvp-transport-quic/  # communication chiffrée
  kvp-core/            # sessions, identités, orchestrateur
  kvp-agent/           # logique client Windows / profils
  kvp-server/          # service Windows Server
  kvp-lab/             # simulateur et CLI de test
  kvp-telemetry/       # traces, métriques, logs
windows/
  driver/              # projet WDK séparé, jamais implicitement installé
  service-host/        # installation du service, IPC local
  ui/                  # client C# WinUI 3
server/
  control-api/         # ASP.NET Core, OpenAPI versionnée
  web/                 # React, design validé
contracts/             # OpenAPI, JSON Schema, événements
lab/                   # topologies virtuelles, scénarios non-prod
scripts/               # build/test/diagnostics read-only
backlog/; docs/; assets/
```
Les noms sont proposés, pas des contrats existants ; Codex peut affiner après justification dans une ADR.

## Événements et modèles minimaux
- `Hub { id, name, tenant_id, mode=L2|L3|HYBRID, vlan_policy, enabled, policy_version }`.
- `Port { id, hub_id, kind=CLIENT|BRIDGE|ROUTER|CASCADE, admin_state, effective_state, restrictions }`.
- `Adapter { id, windows_guid, name, mac, mtu, profile_id, enabled }`.
- `Session { id, principal_id, device_id, hub_id, peer, node_id, ip_lease, state, since, counters }`.
- `BridgeBinding { hub_id, node_id, nic_id, vlan_id, owner_epoch, last_fencing_token }`.
- `Policy { version, role, scope, action, decision, signed_at }`.
- `AuditEvent { id, actor, target, action, result, correlation_id, timestamp }`.

## Interfaces internes à stabiliser avant implémentation parallèle
- `EthernetPort` : `send(frame)` / `receive(frame)` avec contrôle de taille ; support d'injection de ports de simulation.
- `Hub` : `attach_port`, `detach_port`, `forward`, `get_fdb`, `learn_mac`, `clear_fdb` ; renvoyer erreurs typées.
- `TransportSession` : `authenticate`, `bind_to_hub`, `send_frame`, `recv_frame`, `heartbeat`, `close`.
- `NetworkAdapterProvider` : `list/create/remove/enable/disable/set_mtu` ; impl Windows distinct du `MockAdapterProvider`.
- `BridgeProvider` : `enumerate_targets`, `prepare`, `activate`, `deactivate`, `health`; aucun accès au VLAN de prod depuis tests génériques.
- `Authorization` : `is_allowed(principal, action, resource, context)` appelé **côté serveur**, pas seulement dans l'UI.

## Versionnement et compatibilité
Protocole natif versionné ; rejeter versions incompatibles avec erreur explicite ; limits et tailles maximum définies ; négociation d'extensions avec allowlist. Toute option désactivée par défaut au niveau réseau réel.

## Décisions ADR à rendre
ADR-001 Rust/QUIC, ADR-002 WDK NDIS/NetAdapterCx, ADR-003 HA fencée, ADR-004 admin API & stockage, ADR-005 séparation L2/L3 et coexistence SoftEther.
