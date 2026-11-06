# Observation du runtime provider — LAB_ONLY, 6 novembre 2026

Base : `b977b3ef0042045e9159803106b246eedfe101a8`. Branche distincte
`codex/s12-server-provider-runtime`. Ce lot ne modifie pas le pilote.

L'API expose deux lectures administratives du moteur réellement configuré :

| Endpoint | Observation | Limite conservée |
| --- | --- | --- |
| `GET /api/v1/engine/provider-authority` | Inventaire des ports, sessions/générations, révision et digest de politique du moteur | `engine_virtual_resources`, inventaire limité aux ressources configurées ; propriété OS et activation indisponibles |
| `GET /api/v1/engine/provider-runtime` | Tentatives HOLD historiques, phase, motif d'arrêt, PID observé, génération mTLS, digest de politique et corrélation | `provider_held_lifecycle` ; un PID ou la phase `held` ne prouve ni tunnel ni trafic ni droits actuels |

L'organisation provient du principal authentifié. Les paramètres de requête
client sont refusés. Le runtime exige la permission dédiée
`engine.provider.runtime.read`, accordée au seul administrateur ; l'autorité
conserve le droit de planification. L'API écrit intention et résultat dans
l'audit avant de rendre un succès. Les réponses exigent `Cache-Control: no-store`
du moteur et le conservent côté API. Le jeton de contrôle reste côté serveur.

Le [complément API/Web Sprint 12.7](SPRINT12_7_API_WEB_RESULTATS.md) décrit la
supervision Diagnostics, les réponses 503, la corrélation, l'idempotence des
lectures et les nouvelles vérifications. Le [contrat HTTP local](provider-runtime.openapi.yaml)
est limité au runtime ; aucun endpoint d'arrêt ou d'activation n'y est déclaré.

Les lecteurs bornent le corps à 128 Kio et deux secondes, exigent les champs
exacts et refusent les doublons, champs inconnus, organisations divergentes,
phases inconnues, faux `connected`, fallback, provenance malformée et compteurs
de sessions incohérents. L'inventaire a une validité maximale de cinq secondes ;
le status runtime porte une date de collecte datant de moins de cinq secondes.
Les tentatives individuelles restent des observations historiques, même si le
document HTTP est frais. Aucune lecture n'autorise une nouvelle activation.

Le transport moteur reste le canal loopback avec jeton préexistant. Cette
extension ne lui attribue pas une identité serveur mTLS indépendante. Elle ne
vérifie pas une nouvelle signature côté .NET : le moteur possède et vérifie
la politique signée. Le plan et la connexion publics restent **503**, y compris
face à un faux succès moteur. Aucun bouton d'activation n'est ouvert dans le Web.

## Vérifications observées

- Suite HTTP .NET Release : code 0, avec nouveaux refus d'authentification/rôle,
  organisation injectée, absence de no-store, preuve périmée et faux Connected.
  Les réponses moteur de cette suite sont des **doubles explicites**.
  [Sortie conservée](evidence/provider-runtime-20261106/managed-tests.txt).
- `real_engine_plan.py` : code 0 après correction du parseur de provenance
  `engine-<32 hex>`. Serveur Rust et API réels, QUIC/mTLS réel en loopback,
  politique Ed25519 éphémère fixture, génération et digest exacts relus par
  l'API, runtime neuf vide, POST réellement refusé 503 avec
  `machine_ownership_unavailable`, arrêt/récolte par le superviseur pidfd.
  Ce test n'est pas un tunnel OpenVPN et ne qualifie aucun trafic VPN.
  [Sortie conservée](evidence/provider-runtime-20261106/real-engine-api.txt).
- Régression Python `test_real_engine_plan_correlation.py` : quatre tests,
  code 0 ; données injectées, aucune preuve native attribuée à cette suite.

Reproduction depuis la racine du worktree sur Windows avec WSL Ubuntu-26.04 :

```powershell
$env:Logging__LogLevel__Default='Warning'
dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests -c Release
python -m unittest discover -s server/control-api/Kermaria.ControlApi.IntegrationTests -p test_real_engine_plan_correlation.py
python server/control-api/Kermaria.ControlApi.IntegrationTests/real_engine_plan.py
```

Le [rapport moteur local](../../crates/kvp-server/PROVIDER_RUNTIME.md) décrit
le cycle HOLD natif et ses limites. La documentation globale et le backlog
restent à intégrer par le responsable du pilote : leur édition serait hors
du scope autorisé. Production HOME.BZH, hyperviseurs, pilotes, `kvp-policy`,
`kvp-openvpn` et phase 10E restent hors de ce lot.
