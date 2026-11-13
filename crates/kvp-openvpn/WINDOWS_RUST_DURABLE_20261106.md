# Contrôleur OpenVPN Windows maintenu sous bail — 6 novembre 2026

Chantier limité à `crates/kvp-openvpn/**`, branche `codex/s12-openvpn-durable`,
base pilote propre `cdcb35b9462d4dc30b2e9d80c700107ed2b01816`.
Worktree distinct :
`C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\s12-openvpn-durable\source`.
Ce document tient lieu d'état local ; les documents globaux du pilote restent
hors du périmètre d'écriture demandé.

**État final : prototype compilé, testé localement et qualifié natif LAB_ONLY
pour maintien au-delà de 45 s, arrêt demandé et expiration du bail court.
Le marqueur combiné est acquis sur les deux VM. Produit toujours NO-GO.**

## Diagnostic et correction

L'ancien `poll` relit jusqu'à 100 logs en cache, cherche TLS/AES par
sous-chaînes, puis lit le dernier état management et accepte uniquement
`CONNECTED,SUCCESS`. Les booléens TLS/AES sont cumulés sans timestamp. Les
transitions intermédiaires, notamment une reconnexion, peuvent manquer à
cette interrogation. Un timeout sur une lecture à la limite du bail pouvait
également survenir avant le nouvel appel à `lease()`, sans marqueur explicite
d'expiration.

Ces défauts de collecte/corrélation sont établis en source. **La cause exacte
du marqueur historiquement absent n'est pas démontrée par les anciennes
preuves** : elles n'enregistraient pas les réponses management ni les trois
indicateurs séparément. Les diagnostics rétrospectifs natifs assainis des
essais 07/08 sont conservés avec les SHA-256 des logs dans
`evidence/windows-rust-durable-20261106/historical-log-diagnostics.json`.
Chaque rôle possède une ligne TLS 1.3 et AES-GCM correspondant aux anciens
motifs, et une initialisation sans `With Errors`. L'éviction du cache reste
une hypothèse, pas une cause historique revendiquée.

**Cause démontrée de disparition du marqueur dans les relevés :** le banc
PowerShell historique filtre les sorties avec
`^LAB_ONLY [a-z_]+=[a-zA-Z0-9_= .]+$`. La clé initiale `tls13` contient des
chiffres et ne correspond jamais à `[a-z_]+`. Une ligne combinée réellement
émise est donc éliminée par la collecte. Les clés numériques dans les valeurs
étaient déjà acceptées ; l'erreur porte sur le premier nom d'attribut.
Le filtre corrigé accepte `[a-z][a-z0-9_]*` et conserve les contraintes sur
les valeurs. Le test PowerShell lit les deux filtres réels dans l'AST du banc,
reproduit le rejet historique du marqueur et vérifie sa conservation ainsi
que le rejet de texte libre/chemins.

Le premier essai de cette reprise, `native-positive-01.json`, a maintenu les
mêmes processus durant environ 50/54 secondes, avec ICMP 3/3 chaque sens aux
deux relevés, arrêt code 0, rejeu refusé et baselines restaurés. Ses diagnostics
enregistrent les trois indicateurs vrais ensemble ; son ancien filtre élimine
encore la ligne combinée. Le fichier est conservé intact, sans ajout
rétroactif de marqueur. Cette preuve explique une absence dans l'export ;
elle n'explique pas à elle seule le timeout historique à 30 secondes de 07.

Le nouveau collecteur privé active `state on` et `log on` avant HOLD release,
sur le même canal authentifié/PID détenu. Il démultiplexe notifications et
réponses, conserve le tampon entre commandes, lie les preuves horodatées à
la libération HOLD et invalide reconnexion, état perdu, nouvelle négociation,
timestamp incohérent, crypto inattendue ou réponse malformée. Les détails
`ERROR` et `ROUTE_ERROR` restent refusés. Aucune configuration ni adresse
absente ne constitue une preuve. Bornes : 4 096 octets/ligne, 256 trames et
128 Kio/réponse, avec échéance absolue. Les catégories de rejet exportées
sont fixes et n'incluent aucun texte backend/OS.

Le timeout de bail est classé avant le teardown coopératif, sans transformer
une erreur de protocole ou un timeout antérieur en expiration. Le plafond
de 90 secondes, les signatures, l'anti-rejeu, les pins, le Job et les entrées
produit fermées restent imposés.

Sources primaires consultées : [interface management](https://openvpn.net/community-docs/management-interface/),
[manage.c v2.7.0](https://github.com/OpenVPN/openvpn/blob/v2.7.0/src/openvpn/manage.c)
et [init.c v2.7.0](https://github.com/OpenVPN/openvpn/blob/v2.7.0/src/openvpn/init.c).
La source amont 2.7.0 éclaire le protocole ; elle n'est pas présentée comme
le code source attesté du binaire externe 2.7.8-I002 installé.

## Vérifications locales acquises

Sur Windows RDC-07, Rust 1.99.1 GNU avec LLVM-MinGW existant : **87 tests
réussis, deux opt-in ignorés**, formatage vérifié et Clippy tous targets /
features avec `-D warnings` réussi. Le script PowerShell modifié passe le
parseur sans erreur. Ces tests incluent les limites/erreurs du protocole,
notifications conservées au-delà de 100 messages, faux indices dans options,
horodatages, reconnexion, démultiplexage TCP, textes localisés et octets lents.
Ils ne constituent pas une preuve de tunnel dans les VM.

Le sous-agent GPT-6.1 High a signalé un refus automatique de sa commande
incluant le nettoyage du répertoire temporaire de build, motif unique
`blocked by policy`. La suppression n'a pas été réessayée. Le répertoire
`tests/.build/` reste non suivi et exclu des commits ; le refus n'est pas
contourné et n'est pas attribué à une sous-opération non identifiée.

## Prévol et retour arrière

Le prévol en lecture seule a relu les deux seules VM autorisées sur
`KERMARIA-SRV-01.home.bzh`, sans changement global de l'hyperviseur :

| Rôle | VM ID | TAP / index | Checkpoint pré-tunnel |
|---|---|---|---|
| Serveur | `c31f4734-7a60-4851-8925-a4c70175a0e1` | `A0BBD388-0265-45B2-A8DA-2B2713CB8E20` / 14 | `90cdfe00-15ff-4113-8615-d5c66b6ace3b` |
| WPF | `f3449f28-bf6d-44e1-9041-d376dcfae087` | `83DA4E99-0737-40EE-82A6-44F0DCBE4F7F` / 10 | `7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d` |

Les VM sont Running, Secure Boot actif, avec deux NIC serveur et une NIC WPF,
toutes sur des switches Private. Le fil commun existant est
`f0e42b40-096d-4807-aa63-e3dc077f5a96`. Les TAP sont Disconnected,
sans OpenVPN ni contrôleur préexistant, port UDP 31285 occupé, règle du banc,
route par défaut, route TUN ou forwarding. Les pare-feu sont actifs.

BitLocker WPF : CIM `ConversionStatus=1`, `ProtectionStatus=0`. Serveur :
namespace CIM absent (`0x8004100e`), cmdlet et `manage-bde.exe` absents ;
**état inconnu**. Aucune protection n'est désactivée pour ce chantier.
Les checkpoints sont relus par UUID exact, sans restauration ni reboot.
Leur restaurabilité et les sauvegardes externes restent **non vérifiées**.
L'essai ne modifie ni démarrage, ni disque système, ni pilote installé.

Retour principal prévu : stop par le canal authentifié possédé, récolte du
processus/Job, vérification des filtres exacts avant suppression des seules
règles temporaires, contrôle du GUID/index TAP et de son état déconnecté,
absence d'adresse TUN avant restitution du DHCP initial, retrait des nouvelles
clés/profils et comparaison des baselines collectées. Les adresses/routes
résiduelles ambiguës sont un échec ; aucune suppression déduite d'un préfixe.
Aucune restauration automatique de checkpoint ni nettoyage antérieurement
refusé. Les clés TLS/fixture restent dans les invités ; aucun secret n'est
exporté vers Git ou la conversation.

## Banc et critères

Le scénario Positive sonde trois paquets ICMP dans chaque sens à 20 et 45
secondes après lancement des deux contrôleurs, puis demande stop avant la fin
du bail signé (85 secondes au total). Le scénario LeaseExpiry effectue les
mêmes sondes sous un bail signé de 70 secondes au total, puis attend l'arrêt
spontané sans envoyer stop. Les deux expirations signées sont liées aux deux
VM/TAP, profils et empreintes de certificats ; plafond Rust inchangé à 90 s.

Une qualification positive exige simultanément le marqueur Rust combiné,
des snapshots natifs avec mêmes PID de contrôleur/backend, TLS 1.3/AES-GCM,
TUN L3, ICMP et routes exactes, puis retour aux baselines. Une commande
PowerShell terminée avec code zéro ne suffit pas. L'arrêt normal, l'expiration
et la révocation par une autorité produit restent des propriétés distinctes.

## Résultats natifs acquis

Code Rust figé dans `385cff8dc6fb798fec0d0805fac946d67f313b22` ; collecte
corrigée dans `0ce7e660f122d78e01ac41184413911f57d40bc4`, sans changement
des sources Rust. Les mêmes deux SHA-256 EXE sont vérifiés dans les trois
essais. Contrôleur :
`DCE614743CDB80A0F072F40086EC917C132C62C92786119D7253C369552AB173`.
Émetteur fixture :
`5B1B8B5E7F6C47ECA3CF7376495C5FFF151EFE3628377CDF4024B9954C45C62B`.

| Essai | Observation native | Fermeture et retour |
|---|---|---|
| Positive 01 | Même contrôleur/backend, ICMP 3/3 par sens à 20/45 s ; trois indicateurs vrais dans diagnostics ; ancien filtre élimine la ligne combinée | Stop demandé, codes 0, durées WPF 49,626 s / serveur 53,856 s ; rejeu refusé, baselines identiques |
| LeaseExpiry 01 | Marqueur combiné présent par rôle ; ICMP 3/3 par sens à 20/45 s ; mêmes PID et trois routes TUN exactes | Aucun stop envoyé ; `signed_lease_expired=true`, codes 1/TimedOut attendus ; zéro backend, adresse TUN ou réponse ICMP après fermeture ; baselines identiques |
| Positive 02 | Marqueur combiné présent par rôle ; ICMP 3/3 par sens à 20/45 s ; mêmes PID, TAP Up et routes exactes | Stop demandé, codes 0, durées WPF 49,443 s / serveur 53,380 s ; vrai rejeu refusé `AlreadyExists`, baselines identiques |

L'expiration signée vaut epoch `1793964300` (11:25:00 UTC). Les processus
terminent à 11:25:00,1402428 UTC côté serveur et 11:25:00,2745286 UTC côté
WPF. Leur durée totale vaut respectivement 64,279 et 63,889 secondes,
incluant le temps de qualification. Ces temps Windows observés ne sont pas
une garantie temps réel. Les codes 1/TimedOut de ce scénario représentent
le refus fermé attendu à expiration, après un tunnel qualifié.

Les trois relevés conservent `ProductConnected=false`, un prévol complet
avant les nouvelles mutations, Secure Boot actif, aucune nouvelle clé TLS
ou d'émetteur restante et zéro OpenVPN après arrêt. Les comparaisons couvrent
les champs de baseline effectivement collectés, pas tout l'état de l'OS.
Les clés publiques/ancre et signatures fixture ne prouvent pas une autorité
Kermaria produit ni la provenance indépendante des snapshots OS.
Voir [les preuves et leur vérificateur](evidence/windows-rust-durable-20261106/README.md).

## Reproduction locale

La chaîne Windows GNU/LLVM-MinGW existante est utilisée avec PATH de processus
et `RUSTFLAGS=-C link-self-contained=yes`, sans installation système.

```powershell
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --all-features -- -D warnings
cargo build --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --release --features lab-probe --bin kvp-openvpn-windows-tunnel-lab --bin kvp-openvpn-tunnel-grant-lab
# Révision source figée ; PSCredential préexistants seulement en mémoire.
& crates/kvp-openvpn/windows/Invoke-RustTunnelLab.ps1 -Scope LAB_ONLY `
  -WpfCredential $wpfCredential -ServerCredential $serverCredential `
  -BinaryDirectory crates/kvp-openvpn/target/release `
  -SourceRevision $sourceRevision -RunId identifiant-neuf -Scenario Positive
```

Le vérificateur hors ligne dans `evidence/windows-rust-durable-20261106/`
authentifie les grants fixture et vérifie la cohérence des relevés assainis.
Il ne fournit pas d'attestation indépendante de leur provenance OS.

## Limites

Ce contrôleur est un prototype LAB_ONLY sous grant fixture. Il ne publie
aucun `Connected` moteur, API, SCM ou Web. Autorité Kermaria produit,
révocation produit, propriété globale des ressources, renouvellement de bail,
reconnexion, endurance longue et déploiement produit restent hors preuve.
OpenVPN Community et TAP-Windows6 sont externes et déjà installés.
Phase 10E suspendue ; production et pilote Kermaria inchangés.
