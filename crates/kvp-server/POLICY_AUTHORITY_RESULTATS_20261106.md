# Remise — autorité politique/révocation séparée, 6 novembre 2026

**Composant LAB et contrat exécutables livrés ; autorité externe provisionnée
et admission produit NON acquises. OpenVPN en standby.** Le chantier s'arrête
après les travaux et vérifications déjà engagés, conformément au dernier
ordre utilisateur. Aucun nouveau chantier ou nouvelle campagne VM/tunnel.

## Révisions et périmètre

Base pilote vérifiée à l'ouverture et à la première lecture de remise :
`95ed86191903a717cda8e63f9c945562b402d10a`, branche
`lab/p10-realdata-trial-01`, arbre propre aux deux lectures.
À la dernière lecture, le pilote a avancé parallèlement à
`03ee15c4f95cda3bca6f591debadcc09467d00c6`, toujours propre : `f419dbd`
puis `03ee15c`, exclusivement sous `crates/kvp-openvpn/**`, sans chevauchement
avec cette remise. Ces commits ne sont pas produits par ce chantier.
Aucune édition, intégration ou déploiement du pilote n'a été effectué ici ;
la combinaison de ces commits avec cette livraison n'a pas été testée.

Worktree de livraison :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-independent-policy-authority-20261106\source`.
Branche : `codex/s12-independent-policy-authority-20261106`.
Commit fonctionnel testé : **`2cfd06a9a849ceff24e228b18ee458266b0a0a49`**.
Le commit de remise qui suit ajoute seulement ce bilan et les preuves.

Toutes les écritures suivies restent sous `crates/kvp-server/**`. `kvp-openvpn`,
API/Web, autres crates, Cargo.toml et Cargo.lock racine sont intacts. Les
documents globaux `backlog/LOTS_CODEX.md`, `docs/ETAT_IMPLEMENTATION.md` et
`docs/SPRINT12_5_12_7_RESULTATS.md` ne sont pas édités : le périmètre exclusif
de l'ordre courant prévaut. Ce bilan contient l'état local à reprendre.

La mission nocturne fournie et AGENTS.md ont été lus, ainsi que les bilans
12.1–12.7, spécifications, feuille de route et contrats d'autorité/grants,
runtime et planification pertinents. Aucun chantier NDIS n'a été ouvert.
Les sous-agents Terra High mentionnés par la mission n'étaient pas disponibles
dans le catalogue ; réalisation dans le modèle courant, sans substitution.

## Code effectivement livré

- `src/policy_authority_lab.rs` : types stricts de publication et consultation,
  vérification Ed25519 par ring avec séparation de domaine, portée
  organisation/autorité, validité courte, journal propre et checkpoint explicite.
- `src/policy_authority_lab/transport.rs` : serveur et client QUIC mTLS TLS 1.3,
  pin serveur et pins de rôles distincts, nonce aléatoire, budget/tailles bornés,
  refus des réponses incohérentes et absence de fallback.
- `src/bin/kvp-policy-authority-lab.rs` : processus distinct sans moteur,
  écoute loopback éphémère et configuration explicite LAB_ONLY.
- `src/policy_authority_lab/tests.rs` et `tests/policy_authority_process.rs` :
  refus, fichiers/verrous OS, fautes d'écriture/sync, client, vrais processus et
  canaux mTLS, crash/redémarrage et révocation.
- [Contrat et frontières détaillées](POLICY_AUTHORITY_LAB.md).

Le journal conserve les publications complètes signées et synchronise avant
ACK. Une republication identique courante est idempotente ; rollback,
équivocation, ID historique réutilisé, mauvaise chaîne ou mauvais issuer sont
refusés. Un défaut d'écriture/synchronisation empoisonne l'instance. Un journal
absent, vide, tronqué ou incohérent n'est jamais recréé ou réparé implicitement.
Les tests vérifient aussi le refus concurrent sur fichier et lien physique.

Le lecteur reçoit un constat de publication/révocation lié à sa requête,
jamais un permis VPN. Le module n'est installé dans aucune autorité de
planification/runtime. Le seul changement de `src/lib.rs` est son export.
`PlanningAuthority::snapshot()` conserve `None`, le plan public 503,
`activation=unavailable`, sans `Connected` ou libération HOLD.

## Résultats finaux Windows sur le code du commit fonctionnel

Windows natif sur RDC-07, Rust **1.99.1**, cible `x86_64-pc-windows-gnu`,
chaîne LLVM-MinGW déjà présente. PATH de processus uniquement et
`RUSTFLAGS=-C link-self-contained=yes`. Aucun outillage installé ni protection
Windows modifiée. Cargo utilise `--locked --offline` et un target privé au
worktree sous `crates/kvp-server/target/policy-authority-windows`.

| Vérification finale | Résultat exact | Portée |
| --- | --- | --- |
| Bibliothèque `kvp-server`, avec exclusion explicite du test historique défaillant | Code 0 ; **15 réussis, 0 échec, 1 filtré** | Dont les 4 nouveaux tests de bibliothèque d'autorité ; aucune suite complète Windows revendiquée |
| `--test policy_authority_process` | Code 0 ; **4 réussis, 0 échec, 0 ignoré** | Processus, TLS/QUIC, fichiers et verrous Windows réels ; certificats/issuer fixtures |
| Clippy strict `--lib --bin kvp-policy-authority-lab --test policy_authority_process` | Code 0 | Pas de revendication Clippy toutes les anciennes cibles |
| `cargo fmt -p kvp-server --check` | Code 0 | Format Rust |
| `git diff --check` | Code 0 | Espacements du diff local |

Les quatre tests de processus couvrent notamment : lecteur/éditeur séparés,
autre organisation, certificat CA inconnue/expiré/mauvais EKU, absence de
certificat client, mauvaise CA serveur et mauvais pin, signature altérée,
publication/republication, révision périmée, révocation d'un sujet puis du
lecteur lui-même, expiration, arrêt brutal/redémarrage, deuxième processus
concurrent, autorité arrêtée, journal tronqué, messages malformés/trop grands,
ALPN inattendu, nonces distincts et clé TLS distincte de l'issuer.

Les quatre nouveaux tests de bibliothèque couvrent aussi le checkpoint
avancé contre restauration du journal seul, l'équivoque signée, le réemploi
d'ID historique, l'issuer incorrect, le recul d'horloge injecté, les erreurs
d'écriture/sync injectées et le rejet côté lecteur d'une réponse avec nonce,
signature, révision, digest, expiration ou état incohérents. Les injections
ne sont pas présentées comme des pannes matérielles réellement provoquées.

[checks.json](evidence/policy-authority-20261106/checks.json) contient les argv,
codes retour capturés directement par `subprocess.run`, empreintes SHA-256 des
six sources et du binaire Windows exécuté. Les cinq sorties finales sont livrées à côté ; seules les lignes vides
terminales des deux sorties de tests ont été supprimées pour Git. Les empreintes de sources correspondent aux octets locaux
de la vérification, avant normalisation éventuelle LF/CRLF par Git.
SHA-256 du binaire `kvp-policy-authority-lab.exe` :
`a8b308abc551a9d93e9827d73d99daa70faefcf103285e9a6ac809efbc1a03bb`.
Ce relevé est local ; aucune attestation indépendante d'origine n'est prétendue.

## Échecs et résultats intermédiaires conservés

La première compilation Windows échoue au linkage, bibliothèques `gcc` et
`gcc_eh` introuvables. L'option de link autonome déjà documentée dans le dépôt
résout ce problème avec la chaîne existante. Aucun refus de sécurité n'a été
contourné ; il s'agissait d'un diagnostic de compilation.

La tentative de suite complète Windows échoue **avant les intégrations** :
14 tests de bibliothèque réussis et un échec historique dans
`status_plan_tests.rs:134`, `PolicySource::open(...).unwrap()` retourne `Store`.
Cette fixture ne préprovisionne pas son fichier de révision, alors que le
stockage Windows le requiert. Ce fichier de test et le comportement produit
restent inchangés. L'exclusion est seulement un argument de la vérification
ciblée finale ; aucun `ignore` ou retrait de test n'est commité.

Le premier test négatif de messages malformés exigeait une erreur de transport.
Une fermeture QUIC peut rendre un flux vide selon l'ordonnancement. L'assertion
finale exige une réponse RPC complète parsable avant toute acceptation ; un
flux vide/incomplet reste refusé. Cet échec et sa correction concernent le
banc, sans élargissement du protocole serveur.

La suite WSL **déjà engagée** a terminé avec code 0 : **47 tests réussis,
aucun échec ni ignoré** sur l'itération intermédiaire (24 bibliothèque,
2 double endpoint, 2 approbation, 1 promotion, 3 processus autorité et
15 processus historiques). Le test de planification réel loopback y passe,
avec ses autorités de ressources doubles explicitement distinguées. Ce
résultat précède les derniers tests de validation du lecteur et l'extraction
du transport : **ce n'est pas une qualification WSL complète du commit final**.
Il provient de la sortie Cargo observée dans cette conversation ; aucun
journal brut de cette exécution intermédiaire n'a été conservé. Aucune
relance Linux native supplémentaire n'est ouverte après la demande de remise.

Le premier wrapper d'archivage n'a pas résolu Cargo via le PATH d'environnement
enfant de Python Windows ; il a quitté avant le premier test. Le wrapper final
utilise le chemin absolu Cargo, capture les vrais codes et écrit les preuves.

## Limites et décision de remise

L'indépendance réelle de l'issuer, du checkpoint, du stockage et des comptes
reste **non provisionnée/non attestée**. Une restauration cohérente du journal
et de la configuration n'est pas détectée. Il n'existe ni témoin monotone
externe, ni mécanisme de livraison continue des révocations. Une révocation
jamais publiée n'est détectée qu'à expiration du document courant. La liste
porte sur les empreintes DER ; elle ne remplace pas CRL/OCSP ni une autorité
de principal. Les ACL des parents de chemins et la résistance à un opérateur
privilégié ne sont pas établies. Coupure matérielle, snapshots, reboot,
disponibilité sous saturation et Windows Server 2025 restent non qualifiés.

Aucun contrôle VM identité/isolation/BitLocker/checkpoint/rollback n'est annoncé
réussi : aucune VM n'a été utilisée. Pas de configuration de production
HOME.BZH, hyperviseur global, pilote NDIS ou 10E. Aucun moteur, API, Web,
OpenVPN ou autre provider n'est activé. **GO limité au contrat et aux garanties
testées ci-dessus ; autorité indépendante produit et premier provider NO-GO.**

OpenVPN reste en standby. La remise consiste en commits locaux prêts à relire,
sans cherry-pick, push, fusion pilote ou déploiement automatique.
