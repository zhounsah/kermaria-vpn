# Prototype HA en mémoire — LAB_ONLY

Ce crate du workspace simule une seule ressource hub/bridge, deux nœuds A/B, un témoin votant et un point d'accès séparé. Il ne crée aucun bridge, interface, VLAN, socket, route ou adresse IP. Les adresses `192.0.2.10` et `192.0.2.11` sont des valeurs de documentation affichées par le modèle ; aucun paramétrage réseau n'est réalisé.

L'oracle central détient toute l'autorité et séquence les événements : l'élection est une simulation, sans propriété réelle de tolérance aux partitions. Le témoin possède une disponibilité et des liaisons simulées indépendantes des deux serveurs. L'acquisition exige deux votants joignables sur trois. Une majorité sans témoin est possible lorsque les deux serveurs sont joignables. Une minorité réactive arrête son transfert lors de `reconcile` ; un ancien propriétaire figé peut continuer à vouloir transmettre. Avant transfert à l'autre nœud, le point d'accès simulé isole l'ancien propriétaire et son refus de l'ancienne époque est observé. Si le fencing est indisponible ou sans effet, la bascule est refusée. Le point d'accès n'accepte ensuite que le propriétaire et la nouvelle époque ; le redémarrage du précédent reste fermé. Les événements structurés en mémoire ne contiennent pas de secrets et conservent type, nœud, terme et adresse simulée.

Tests : `cargo test --offline -p kvp-ha-lab` ; `cargo clippy --offline -p kvp-ha-lab --all-targets -- -D warnings`. Six scénarios déterministes : panne/reprise et changement d'adresse, propriétaire figé et fencing indisponible ou inefficace, partition minoritaire, perte témoin/quorum, retour de propriété, 32 combinaisons de liens et fencing. Les tests sondent directement le point d'accès avec l'ancienne époque après bascule et redémarrage.

**Limites :** modèle centralisé et synchrone ; aucun algorithme de consensus distribué ni réplication/stockage durable, communication réseau, authentification, certificats, anti-rejeu durable, horloge, élection concurrente, observateur ou fencing matériel réels. Le témoin et le point d'accès sont des objets logiques dans le même processus ; leur indépendance physique n'est pas démontrée. Le test d'une adresse modifiée ne prouve ni reconnexion client, ni DNS/routes, ni restauration de connectivité. Les partitions asymétriques, crashs réels, snapshots, interblocages et tests sur deux serveurs restent à réaliser. Aucun HA réel ou bridge physique n'est autorisé sur la foi de ce modèle ; ADR-010 demeure une proposition.

## Banc multiprocessus LAB_ONLY

Quatre processus séparés (A, B, témoin, point d'accès) échangent par pipes locaux sous le contrôle d'un orchestrateur de test. La terminaison et le redémarrage du processus A, la partition et la restauration d'une époque périmée sont exercés ; le point d'accès refuse l'ancienne époque avant la bascule puis après reprise. Cette partition et les votes sont simulés par l'orchestrateur, sans consensus distribué ni isolation physique. Voir [preuve et limites](../../lab/evidence/phase8-ha-multiprocess/README.md).

Les rôles durables ouvrent leurs journaux préexistants en exclusivité pendant toute leur durée de vie : partage interdit sous Windows et verrou `flock` non bloquant sous Linux sur ext2/3/4 ou tmpfs. Le point d'accès acquiert les deux journaux avant de lire son état ; un échec ferme le processus. Les tests multiprocessus couvrent les détenteurs concurrents, l'inversion des fichiers, un lien physique et la reprise après arrêt brutal. Sous Linux le verrou est consultatif : un programme qui l'ignore peut modifier les fichiers. Le remplacement des fichiers ou une restauration cohérente des deux journaux n'est pas empêché ; ces verrous locaux ne constituent ni un consensus distribué ni un fencing d'infrastructure. Sur les autres systèmes et systèmes de fichiers Linux l'ouverture durable est refusée.

Un scénario combine maintenant la partition simulée d'un propriétaire encore vivant, le crash et la reprise séparés du témoin et du point d'accès durables, puis un nouveau crash après bascule. L'orchestrateur vérifie le refus du vote conflictuel, de l'activation avant fencing, des trames d'ancienne époque et d'une reprise sans fencing du propriétaire courant. Après redémarrage le point d'accès reste fermé. Ce contrôle porte uniquement sur les processus et fichiers du banc : l'orchestrateur simule la partition et les votes, aucun bridge ou fencing externe réel n'est exercé.

Le témoin durable refuse également les journaux non canoniques, incomplets ou dépassant 1 Mio et tout fichier non régulier. Sous Linux, le dernier composant ne peut pas être un lien symbolique ; aucun ancrage de chemin ou protection contre la substitution des ancêtres n'est démontré. Les tests locaux distinguent reprise après arrêt normal et après crash.

Le banc refuse en particulier le montage Windows `9p` de WSL : un essai local y a montré que des liens physiques pouvaient contourner l'exclusion `flock`. La sélection ext2/3/4 et tmpfs ne qualifie pas la résistance aux restaurations, renommages ou écritures non coopérantes.

## Consolidation 12.3 du 6 novembre 2026 — journaux de fencing bornés

Base examinée : `c257eb12aeaf15193b90f310895ec363b44e5adf`. La lecture du journal du point d'accès utilisait `lines()`, qui normalisait les fins CRLF, alors que l'écriture produit exclusivement LF. Elle n'avait pas non plus la limite de taille déjà présente pour le témoin. Un test multiprocessus Windows natif a d'abord échoué sur le code initial : un journal CRLF était accepté.

Les deux journaux du point d'accès sont maintenant lus avec une limite de 1 Mio plus un octet de détection et exigent les enregistrements LF exacts. Avant une nouvelle écriture, le processus vérifie la capacité des deux fichiers ; une saturation termine le processus avant toute écriture ou réponse `FENCED`/`ENABLED`. Les erreurs d'écriture/synchronisation restent fatales et une paire divergente reste refusée au redémarrage. Aucun compactage, réparation ou réinitialisation automatique n'est ajouté.

Validation locale sur Windows, Rust `1.99.1`, cible `x86_64-pc-windows-gnu` : **compilé et testé**. Commandes depuis la racine du worktree, après ajout de `C:\Users\zhounsah\.cargo\bin` au `PATH` de la session :

```text
cargo fmt -p kvp-ha-lab -- --check
cargo test --offline --locked -p kvp-ha-lab --target-dir crates/kvp-ha-lab/target
cargo clippy --offline --locked -p kvp-ha-lab --all-targets --target-dir crates/kvp-ha-lab/target -- -D warnings
```

Résultat : **13 tests multiprocessus et 6 scénarios réussis**, Clippy strict réussi. Les deux nouveaux tests exécutent réellement `ha-lab-worker.exe` avec fichiers locaux : refus CRLF/fichiers surdimensionnés sans modification ; saturation sur une suite de transitions valides, absence d'acquittement et d'ajout partiel, puis redémarrage fermé. Ils réutilisent le banc existant, sans nouveau double. Les tests de verrous, crash, vote conflictuel et ancienne époque sont également passés sur Windows ; les cas conditionnels Linux n'ont pas été exécutés dans cette campagne.

**État exact : prototype LAB_ONLY consolidé, HA produit NO-GO.** L'autorité des votes et la partition restent pilotées par l'orchestrateur ; aucun quorum distribué, fencing d'infrastructure, bridge, trafic réseau ou bascule entre VM n'est validé. Ces essais natifs de processus/fichiers Windows n'établissent aucune connectivité VPN. Aucune VM, service installé, protection Windows ou infrastructure HOME.BZH n'a été modifié ; 10E reste suspendue. L'état est consigné ici pour respecter le périmètre d'écriture exclusif, sans modifier les documents globaux ni le pilote.
