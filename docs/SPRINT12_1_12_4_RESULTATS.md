# Sprints 12.1 à 12.4 — résultats du 5 novembre 2026

Branche d'intégration : `lab/p10-realdata-trial-01`. HEAD initial vérifié : `f25ce75`, arbre propre. Les changements du pilote et les fichiers non suivis de l'agent noyau dans le worktree `main` n'ont pas été touchés. Le kit annoncé sous `contracts/sprint12` n'était présent ni dans la branche pilote ni dans `main` local ; les contrats ont été adaptés directement aux objets v2 existants. **Aucune VM, aucun service distant, certificat, port réseau ou environnement HOME.BZH n'a été modifié dans cette campagne.** 10E reste suspendue.

## Décision par objectif

| Sprint | Décision | Livré et vérifié | Critère restant |
| --- | --- | --- | --- |
| 12.1 | **GO contrat et tests locaux ; NO-GO admission native** | `Gateway` v2 QUIC/IKEv2, `Session.access` optionnel pour compatibilité de lecture v2, liaison `PORT`/`ROUTE`, observation et garde structurelle `kvp-core`. Refus du protocole inconnu, d'IKEv2 sur port L2, du cross-org, de passerelle désactivée, de politique `DENY` et d'observation incohérente. | Politique signée courante, identité authentifiée, route vérifiée et télémétrie issue du moteur. Une conformité de schéma ou un contrôle structurel ne déclenche pas l'admission. |
| 12.2 | **NO-GO Always On opérationnel** | Backoff borné, superviseur machine/user dans le cycle de vie du service pilote SCM, vérification ECDSA d'une politique locale et challenge à nonce HTTPS dans les tests sur doubles. | Fournisseur protégé de politique et clés, anti-rejeu persistant, identité Windows, connexion liée à l'endpoint signé, arbitrage IPC, nettoyage routes/DNS natif confirmé et test réseau. L'adaptateur installé retourne « politique absente » et n'initie aucune connexion. NRPT reste indisponible. |
| 12.3 | **GO banc LAB_ONLY ; NO-GO HA réelle** | Témoin multiprocessus avec vote journalisé avant ACK ; point d'accès simulé conservant époque, propriétaire et fencing dans deux journaux synchronisés. Au redémarrage il reste fermé et refuse l'ancienne époque ; un retour arrière d'un seul journal est détecté. | Consensus distribué, résistance à la restauration cohérente des deux journaux, identité mutuelle, fencing d'infrastructure mesuré hors des nœuds, partition réelle et trafic. Aucun bridge physique activé. |
| 12.4 | **NO-GO admission et interopérabilité natives** | Crate expérimentale autonome de préadmission IKEv2 en lecture seule sur `VerifiedPolicy`, tests négatifs avec fixture signée dans le worktree de l'agent. `Candidate` est consultatif. | Source RRAS fiable, certificats/révocation, politique actuelle, route et ACL appliquées au plan Kermaria, client Windows ↔ RRAS Server 2025, traces IKEv2 et trafic L3 authentifié. Aucune route ni session n'est créée par ce module. |

Un suivi expérimental de persistance Always On a été retiré avant intégration : son ouverture de fichier lors de la construction du superviseur pouvait empêcher le service SCM de démarrer lorsque le répertoire manque, et son état bloquait les reprises après un cycle normal. Le worktree correspondant a été remis propre. **Aucun plancher de révision ni blocage persistant 12.2 n'est livré** ; la seule position sûre reste l'adaptateur de politique indisponible et l'absence de connexion automatique.

## Intégration et vérifications

Commits source et intégration notables : `4c55be5` (contrats), `68cb368` et `e8e90c4` (corrélation et portée), `4c51296`/`caacbe0` (HA), `28f06be` (IKEv2), `d47586f`/`c98f3c9` (Always On). Les travaux HA, IKEv2 et Always On ont été développés en worktrees distincts et intégrés par cherry-pick. Les rapports spécifiques sont [12.2](SPRINT12_2_ETAT.md), [12.3](SPRINT12_3_HA_LAB.md) et [12.4](SPRINT12_4_IKEV2_LECTURE_SEULE.md).

| Commande sur la branche intégrée | Code | Résultat et portée |
| --- | ---: | --- |
| `cargo test --offline -p kvp-protocol -p kvp-core` | 0 | 8 tests contrat/core sur la dernière version 12.1. |
| `cargo test --offline -p kvp-ha-lab` | 0 | 12 tests HA sur la dernière version 12.3 ; aucun réseau/VM. |
| `cargo clippy --offline -p kvp-protocol -p kvp-core --all-targets -- -D warnings` et équivalent `-p kvp-ha-lab` | 0 / 0 | Analyse locale des crates concernées. |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release --ignore-failed-sources` | 0 | Agent compilé, zéro avertissement. |
| `dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj -c Release --ignore-failed-sources` | 0 | WPF compilé, zéro avertissement. |
| `dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj -c Release --ignore-failed-sources` | 0 | API compilée, zéro avertissement. |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release --no-restore` | 0 | Suite client et agent sur doubles, y compris tests Always On et réconciliation 11.2 ; aucune SCM/route native. |
| `npm run build` et `npm test` dans `server/web` | 0 / 0 | Web compilé ; 15 tests. |
| `cargo test --offline --workspace` sur Windows GNU | 101 | Échec avant tests globaux : `dlltool.exe` absent lors de la compilation de dépendances. |
| `cargo test --offline --locked --manifest-path crates/kvp-ikev2-readonly/Cargo.toml` sur Windows GNU | 101 | Même limite `dlltool.exe`, sans conclusion sur le code IKEv2. |
| `cargo test --offline --workspace` puis crate IKEv2 sous WSL de ce worktree | 1 / 1 | Cache Cargo Linux local incomplet (`thiserror`, puis `serde_json`) ; essai réseau suivant interrompu après expiration de la connexion à l'index. |

L'agent IKEv2 a exécuté deux tests d'intégration avec code 0 sous WSL dans son worktree et un cache Cargo distinct, consigné dans son [rapport](SPRINT12_4_IKEV2_LECTURE_SEULE.md). Ce résultat de laboratoire n'est ni une compilation Windows de la branche intégrée ni une preuve RRAS. Le premier build .NET `--no-restore` a échoué (code 1, `System.CodeDom` absent du cache du worktree) ; la restauration et le build suivants ont réussi (code 0). Les schémas JSON ajoutés ont été parsés localement sans erreur. Le dépôt n'a pas de validateur JSON Schema installé dans ce worktree ; la validation des valeurs est testée côté Rust.

## Matrice de recette IKEv2 native à ouvrir seulement sur un périmètre DEV autorisé

| Élément | Cible de preuve | État du 5 novembre |
| --- | --- | --- |
| Serveur | VM DEV isolée Windows Server 2025 avec RRAS, rôle/version, configuration et identité relevés ; retour arrière identifié. | Aucune VM RRAS DEV désignée ou configurée dans cette campagne. |
| Client | VM DEV Windows avec client VPN IKEv2 natif, profil, identité et session observés. | Aucun client IKEv2 natif essayé. |
| Certificats | Chaîne et identité serveur/client ou EAP retenu, validité, révocation, refus du certificat invalide ; aucun secret dans Git. | PKI utilisable non établie ; refus CA antérieur respecté. |
| Ports et réseau | Vérifier UDP 500/4500 et NAT-T dans le réseau privé, absence de conflit ; ne changer aucun port ou firewall de production. | Ni écoute ni capture RRAS observée pour 12.4. |
| Admission Kermaria | Politique Ed25519 courante, même organisation, droit L3 exact, route et ACL appliquées puis retirées. | Précontrôle consultatif uniquement ; aucun raccordement effectif au routeur. |
| Preuve de trafic | Traces IKEv2/ESP ou encapsulation autorisée, adresse, aller/retour L3 authentifié, compteur et nettoyage à la déconnexion. | Aucune trace IKEv2 ni aucun paquet L3 natif. |

Le critère de reprise est une VM RRAS DEV explicitement identifiée et isolée, une PKI et des outils autorisés, puis un plan de recette et de retour arrière pour cette VM. Un service SCM `Running`, un processus RRAS actif, une politique valide en modèle ou un paquet QUIC/NDIS historique ne prouve pas l'admission IKEv2.
