# Sprint 12.3 — banc HA LAB_ONLY

Base : `f25ce75`, branche de travail dédiée. Ce livrable est un prototype local et ne valide aucune HA d'infrastructure.

## Comportement testé

Le banc exécute deux processus représentant les nœuds DEV A et B, un processus témoin et un processus représentant le point d'accès. Un orchestrateur de test commun les pilote par pipes locaux. Les votes, l'appartenance à une majorité et les partitions restent simulés ; les processus ne constituent pas un cluster de consensus. Le modèle en mémoire vérifie séparément le quorum de deux votants et les scénarios de perte de témoin, partition, gel et indisponibilité ou inefficacité du fencing.

Le rôle `WITNESS_DURABLE` ouvre un journal **préexistant**, rejette un journal mal formé, incomplet ou non monotone, et écrit puis synchronise chaque nouveau vote avant de répondre. Un vote répété pour le même candidat et terme est idempotent ; un autre candidat au même terme et tout terme antérieur sont refusés. Le test termine le processus témoin, le redémarre avec le même fichier et vérifie ces refus ainsi que le vote au terme suivant. Un journal absent provoque un arrêt en erreur. Aucun mécanisme n'interdit d'exécuter deux témoins sur le même fichier : le banc suppose un seul détenteur.

Le processus de point d'accès simulé refuse l'activation à une époque non strictement supérieure et tout changement tant que le propriétaire précédent n'est pas isolé. Le test constate depuis l'orchestrateur, par une requête distincte au processus de point d'accès, que l'ancienne époque est refusée avant l'activation du remplaçant ; il vérifie ensuite le rejet de l'ancien propriétaire et l'acceptation du nouveau. L'effet observé reste celui d'un composant logiciel simulé, sans bridge ni trafic réel.

## Vérification locale

Sur Windows, avec le répertoire Cargo de l'utilisateur ajouté à `PATH` :

- `cargo test --offline -p kvp-ha-lab` : code 0, 9 tests réussis (3 multiprocessus, 6 scénarios du modèle), aucun échec.
- `cargo clippy --offline -p kvp-ha-lab --all-targets -- -D warnings` : code 0.
- `cargo fmt -p kvp-ha-lab -- --check` : code 0.

Le premier appel à `cargo` sans ajustement du `PATH` a échoué car la commande n'était pas trouvée ; il n'est pas compté comme test réussi.

## Limites et critères restant à prouver

Le journal est un prototype local append-only avec `sync_all` ; la survie à une coupure matérielle, les garanties du système de fichiers et la synchronisation de la création du fichier ne sont pas qualifiées. Une restauration vers un ancien journal valide, sa suppression suivie d'une recréation vide, ou la concurrence entre témoins ne sont pas détectées. Le terme n'est pas répliqué par consensus, ni protégé contre une restauration de snapshot. Les nœuds et le point d'accès ne conservent pas eux-mêmes un terme durable ; le redémarrage du point d'accès doit être considéré comme une perte d'état et n'est pas testé comme reprise sûre.

Le témoin historique `WITNESS` reste un double non durable pour le test historique ; seul `WITNESS_DURABLE` utilise ce journal. Aucun protocole distribué éprouvé, contrôle d'identité, canal authentifié, fencing matériel indépendant, bridge physique, trafic VPN, horloge décalée ou continuité client n'est qualifié. La perte d'un processus d'accès, les partitions réseau réellement asymétriques et la restauration d'un snapshot exigent une conception et une campagne dédiées. Une observation d'infrastructure indépendante et les exigences de l'ADR-010 restent indispensables avant toute revendication de HA ou activation de bridge physique. Aucune VM ni infrastructure HOME.BZH n'a été modifiée pour ce sprint.
