# Sprint 12.3 — banc HA LAB_ONLY

Base : `f25ce75`, branche de travail dédiée. Ce livrable est un prototype local et ne valide aucune HA d'infrastructure.

## Comportement testé

Le banc exécute deux processus représentant les nœuds DEV A et B, un processus témoin et un processus représentant le point d'accès. Un orchestrateur de test commun les pilote par pipes locaux. Les votes, l'appartenance à une majorité et les partitions restent simulés ; les processus ne constituent pas un cluster de consensus. Le modèle en mémoire vérifie séparément le quorum de deux votants et les scénarios de perte de témoin, partition, gel et indisponibilité ou inefficacité du fencing.

Le rôle `WITNESS_DURABLE` ouvre un journal **préexistant**, rejette un journal mal formé, incomplet ou non monotone, et écrit puis synchronise chaque nouveau vote avant de répondre. Un vote répété pour le même candidat et terme est idempotent ; un autre candidat au même terme et tout terme antérieur sont refusés. Le test termine le processus témoin, le redémarre avec le même fichier et vérifie ces refus ainsi que le vote au terme suivant. Un journal absent provoque un arrêt en erreur. Les processus témoins concurrents ouvrant le même fichier (y compris par lien physique) sont refusés : le handle conserve l’exclusivité jusqu’à la sortie normale ou brutale. Sous Linux le verrou `flock` est consultatif et le banc n'accepte que les systèmes de fichiers ext2/3/4 et tmpfs ; sous Windows l’ouverture interdit le partage.

Le processus de point d'accès simulé refuse l'activation à une époque non strictement supérieure et tout changement tant que le propriétaire précédent n'est pas isolé. Le test constate depuis l'orchestrateur, par une requête distincte au processus de point d'accès, que l'ancienne époque est refusée avant l'activation du remplaçant ; il vérifie ensuite le rejet de l'ancien propriétaire et l'acceptation du nouveau. L'effet observé reste celui d'un composant logiciel simulé, sans bridge ni trafic réel.

## Vérification locale

Sur Windows, avec le répertoire Cargo de l'utilisateur ajouté à `PATH` :

- `cargo test --offline -p kvp-ha-lab` : code 0, 12 tests réussis (6 multiprocessus, 6 scénarios du modèle), aucun échec.
- `cargo clippy --offline -p kvp-ha-lab --all-targets -- -D warnings` : code 0.
- `cargo fmt -p kvp-ha-lab -- --check` : code 0.

Le premier appel à `cargo` sans ajustement du `PATH` a échoué car la commande n'était pas trouvée ; il n'est pas compté comme test réussi.

## Limites et critères restant à prouver

Le journal est un prototype local append-only avec `sync_all` ; la survie à une coupure matérielle, les garanties du système de fichiers et la synchronisation de la création du fichier ne sont pas qualifiées. Une restauration vers un ancien journal valide ou sa suppression suivie d'une recréation vide ne sont pas détectées. Les verrous locaux ne protègent pas contre un remplacement du fichier ou un processus non coopérant. Le terme n'est pas répliqué par consensus, ni protégé contre une restauration de snapshot. Les nœuds ne conservent pas eux-mêmes un terme durable. Le rôle historique `ACCESS` reste un double en mémoire ; `ACCESS_DURABLE` conserve son état mais redémarre fermé.

Le témoin historique `WITNESS` reste un double non durable pour le test historique ; seul `WITNESS_DURABLE` utilise ce journal. Aucun protocole distribué éprouvé, contrôle d'identité, canal authentifié, fencing matériel indépendant, bridge physique, trafic VPN, horloge décalée ou continuité client n'est qualifié. La perte d'un processus d'accès, les partitions réseau réellement asymétriques et la restauration d'un snapshot exigent une conception et une campagne dédiées. Une observation d'infrastructure indépendante et les exigences de l'ADR-010 restent indispensables avant toute revendication de HA ou activation de bridge physique. Aucune VM ni infrastructure HOME.BZH n'a été modifiée pour ce sprint.

## Complément 12.3 — reprise du point d'accès simulé

Le rôle `ACCESS_DURABLE` exige deux fichiers préexistants et distincts contenant l'enregistrement initial `0 0 - 0 0`. Il y inscrit, avec une séquence croissante, l'époque, le propriétaire et les deux états de fencing. Chaque commande `FENCE` ou `ENABLE` qui change l'état écrit et synchronise les deux journaux avant l'acquittement. Une erreur d'écriture ou de synchronisation termine le processus sans réponse de succès. Au démarrage, les journaux doivent être identiques, complets et constituer une suite de transitions valides ; sinon le processus échoue fermé. L'activation en cours n'est jamais restaurée automatiquement : une reprise exige une nouvelle époque et, pour changer de propriétaire, le fencing préalable enregistré.

Les tests multiprocessus terminent puis relancent le point d'accès avec ses fichiers : l'ancienne époque et le changement de propriétaire sans fencing sont refusés ; un fencing enregistré reste effectif après une seconde relance. Ils vérifient également le refus d'un fichier absent, vide, incomplet, divergent ou contenant une transition invalide. La restauration d'une copie ancienne du seul journal principal est détectée grâce au second journal et bloque le redémarrage. Un rejeu de l'ancienne époque après reprise est refusé.

**Limites supplémentaires :** les deux fichiers sont des doubles logiciels sur le même poste de test, sans stockage indépendant ni protection contre un opérateur privilégié. Une restauration cohérente des deux fichiers, leur remplacement coordonné par deux copies anciennes valides, ou une modification par un processus non coopérant pendant l'exécution ne sont pas détectés. Les garanties de `sync_all` en cas de coupure matérielle ne sont pas qualifiées. Le point d'accès n'authentifie ni les commandes ni le témoin et n'applique rien à un port ou bridge réel. Le refus du rollback d'un seul fichier est donc une propriété du banc, pas une preuve de sûreté après snapshot d'infrastructure.


## Exclusivité du témoin durable — consolidation locale

Le verrou existant est pris sur le journal préexistant avant sa lecture et reste porté par le handle durant toute la vie du témoin : ouverture sans partage sous Windows, `flock(LOCK_EX | LOCK_NB)` sous Linux sur ext2/3/4 ou tmpfs ; sur les autres systèmes et systèmes de fichiers Linux, le rôle durable refuse de démarrer. L'échec d'ouverture ou de verrouillage ne produit aucun vote. Un arrêt normal ou brutal ferme le handle ; un nouveau témoin relit le même journal avant de voter. Les fichiers non réguliers sont refusés ; sous Linux, l'ouverture refuse aussi un lien symbolique final et utilise le mode non bloquant pour ne pas rester suspendue sur un FIFO. Ces contrôles s'appliquent également aux fichiers du point d'accès durable qui partagent la même fonction d'ouverture.

Le lecteur du témoin refuse les enregistrements non canoniques, les lignes vides, les fins CRLF, un journal incomplet ou supérieur à 1 Mio. Un vote qui dépasserait cette limite termine le témoin avant acquittement. Les tests locaux démarrent réellement deux témoins sur un même fichier et un lien physique, vérifient les refus concurrents, l'absence de modification du journal, puis sa reprise après arrêt normal et après terminaison brutale. Les cas dégradés incluent fichiers absents, mal formés, trop grands et, sous Linux, lien symbolique final et FIFO.

Le verrou Linux reste consultatif. Il ne protège pas contre un autre programme qui l'ignore, la substitution ou le renommage du journal ou d'un répertoire parent, une restauration de snapshot ou un stockage réseau aux garanties différentes. Le refus Linux du lien symbolique final ne prouve pas l'intégrité des ancêtres ; aucun contrôle équivalent de reparse point Windows n'est revendiqué. Les tests ne constituent ni un consensus, ni un fencing d'infrastructure, ni une preuve de HA réelle ; aucun bridge physique ou environnement HOME.BZH n'est utilisé.

Un essai WSL sur le montage Windows `9p` a montré que deux liens physiques vers un même fichier ne partageaient pas l'exclusion `flock` attendue. Le banc refuse donc ce système de fichiers ainsi que tout type Linux autre qu'ext2/3/4 ou tmpfs, plutôt que de déduire une garantie de verrouillage. Cette restriction est une défense prudente pour le banc, pas une qualification de toutes les variantes d'ext2/3/4 et tmpfs ni du stockage sous-jacent.
