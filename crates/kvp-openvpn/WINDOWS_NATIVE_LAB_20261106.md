# Essai Community Windows natif — LAB_ONLY, 6 novembre 2026

> Suite isolée : [frontière de prévol Rust Windows](WINDOWS_RUST_HELD_20261106.md).
> Elle ne lance pas Community. Le tunnel décrit ici reste un banc opérateur
> distinct et ne prouve pas une session sous supervision Rust Windows.

Base : `9ba96ae123d55d322a38470d3a2ec89dadccac20`, worktree distinct
`s12-openvpn-windows-native-lab/source`, branche `codex/s12-openvpn-windows-native-lab`.
Ce rapport tient lieu de mise à jour d'état : seuls la crate et le répertoire
de preuves propre à cet essai sont autorisés en écriture dans le dépôt.

## Plan fixé avant mutation

Deux VM autorisées sur `KERMARIA-SRV-01.home.bzh` uniquement :
`KVP-P10-WPF-NATIVE-20261105` (`f3449f28-bf6d-44e1-9041-d376dcfae087`) et
`KVP-P10-SERVER` (`c31f4734-7a60-4851-8925-a4c70175a0e1`).
Prévol : identité, réseau Private, Secure Boot, checkpoints, OS, services,
processus, interfaces/adresses/routes, pare-feu et magasins de certificats.
Les relevés `baseline-*.json` précèdent toute mutation de cet essai.

Transport envisagé : UDP IPv4 `198.18.20.1:31285` ↔ `198.18.20.4:31285`,
sur le seul vSwitch privé commun existant. Ces adresses de banc sont déjà
configurées dans les invités ; aucun routage physique ni NAT à créer.
TUN L3 émulé par les TAP-Windows6 installés, réseau d'essai `10.253.125.0/30`,
serveur `.1`, client `.2`. Aucun bridge, forwarding, DNS, route par défaut,
profil auto-start ou accès au réseau au-delà du pair. Aucun état Kermaria modifié.

Feuilles RSA éphémères dédiées à OpenVPN (validité maximale deux heures),
auto-signées via API cryptographique existante, sans CA Kermaria ni import
magasin. Clés privées exclusivement dans l'invité, sous un emplacement dont
les ACL préexistantes conviennent ; aucun changement de droits. Épinglage
SHA-256 du pair des deux côtés, TLS limité à 1.3, AES-GCM, compression refusée.
Le [manuel officiel 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)
documente `peer-fingerprint` sans CA et les options TUN/TLS utilisées.

## Retour arrière ciblé

Créer d'abord un checkpoint neuf `KVP-OPENVPN-PRETUNNEL-20261106` de chaque VM,
en conservant les checkpoints existants. Ne modifier aucun paramètre global.
Après chaque essai, arrêter seulement le processus lancé, contrôlé par PID,
date de création et chemin ; ne jamais arrêter les services éditeur/Kermaria.
Retirer seulement les règles pare-feu créées avec noms uniques de cet essai,
après vérification des filtres. Supprimer uniquement l'adresse IPv4 de banc
exacte du TAP exact si elle existe, puis restaurer son mode DHCP initial.
Laisser les routes à Windows/OpenVPN et comparer les ensembles complets ;
aucun nettoyage d'une route dont la propriété est incertaine.

Les fichiers secrets créés par ce nouvel essai sont des cibles distinctes des
deux cibles de nettoyage antérieurement refusées. Leur nettoyage éventuel est
limité aux noms exacts créés dans le nouveau répertoire invité ; aucun effacement
récursif ni suppression sur l'hôte de transfert. Au premier refus, arrêter la
voie concernée et conserver un constat assaini, sans réessai reformulé.

Si le retour ciblé échoue, arrêter la campagne et rendre le résidu explicite.
Le checkpoint neuf fournit un repli VM-local : seulement après vérification
d'absence d'autre travail concurrent, arrêt normal de la VM exacte, restauration
par ID exact puis démarrage et comparaison au baseline. Ne pas utiliser les
anciens checkpoints préinstallation pour nettoyer un simple tunnel.

Le module `CommunityInventory.psm1` reste interdit sur WPF après son refus
Restricted. Les lectures natives distinctes n'en exécutent aucun contenu.
Aucun changement d'ExecutionPolicy, de droits, GPO, protection Windows, NDIS
Kermaria, production ou phase 10E.

## Résultats natifs

**GO limité au banc Community Windows DEV TUN/L3 : TLS 1.3, AES-256-GCM,
ICMP 3/3 dans chaque sens et rejet d'une mauvaise empreinte serveur.**
Le bilan de retour au baseline est dans `verification.json` ; il inclut la
restauration ciblée de DHCP IPv6 décrite ci-dessous. **Admission, supervision
Rust Windows et état `Connected` Kermaria : aucun GO.**

Community installé : **2.7.8-I002 amd64**, EXE Authenticode `Valid`, SHA-256
`02D1F147E58DE4E12735D9D4614A40D69A87A4874928B962AA235264FA364EA1`.
La provenance MSI/GPG et l'installation sont les preuves antérieures de
`WINDOWS_DEV_QUALIFICATION_20261106.md`, conservées dans la base `9ba96ae`.
La signature/hash EXE ont été relus dans cette campagne avant chaque préparation.
Le paquet n'est pas présenté comme la dernière version disponible.

| Observation | Serveur | WPF |
|---|---|---|
| Invité natif | Windows Server 2025 Standard, build 26100 | Windows 11 Professionnel, build 26200 |
| Nom invité | `WIN-A23GHFAEL9P` | `KVP-P10-WPF-05` |
| Réseau de transport | `198.18.20.1:31285` | `198.18.20.4:31285` |
| TUN IPv4 | `10.253.125.1/30` | `10.253.125.2/30` |
| TAP exact | index 14, GUID `A0BBD388-0265-45B2-A8DA-2B2713CB8E20` | index 10, GUID `83DA4E99-0737-40EE-82A6-44F0DCBE4F7F` |
| TLS / données observés | TLSv1.3 / AES-256-GCM | TLSv1.3 / AES-256-GCM |
| ICMP lié explicitement à la source TUN | 3/3 vers `.2`, code 0 | 3/3 vers `.1`, code 0 |
| Après teardown | TAP déconnecté, aucun processus `openvpn` | identique |

Le TUN L3 est **émulé par TAP-Windows6**, avec `dev tun`, `topology subnet` et
`windows-driver tap-windows6`. Ce résultat ne qualifie ni Wintun, ni DCO, ni
un bridge TAP/L2. Aucune nouvelle NIC n'a été installée. Le binaire externe
est lancé directement avec `--config lab.ovpn`, hors `config`/`config-auto`.
Les services éditeur existants restent démarrés dans leur état initial.

Pendant le positif final (observations à 09:33 UTC), chaque invité a exactement
trois routes nouvelles : `10.253.125.0/30`, sa propre adresse `/32` et
`10.253.125.3/32`, sur son TAP exact, next hop `0.0.0.0`. Aucune route initiale
n'est retirée ; aucune route par défaut n'est ajoutée. Les ICMP utilisent
`PING.EXE -4 -n 3 -w 1000 -S <source-TUN> <pair-TUN>`. Les réponses TTL sont
comptées dans le processus natif, avec son code de sortie ; ce ne sont pas des
paquets fabriqués par le banc. Les snapshots de route/interface et les deux
adresses explicites rattachent le trafic à ce TUN entre ces deux invités.
Aucune capture de paquets ni attestation indépendante d'un tiers n'est produite.

## Sécurité des feuilles et cas dégradé

Chaque tentative crée **deux nouvelles feuilles** RSA 3072/SHA-256 par
`RSACng` et `CertificateRequest.CreateSelfSigned`, EKU serveur/client distinct,
`CA=false`, durée deux heures, sans import dans un magasin. Les empreintes
publiques SHA-256 sont épinglées réciproquement par `peer-fingerprint` et les
rôles par `remote-cert-tls`. Les clés PKCS#8 sont sérialisées par l'API CNG,
jamais par une primitive cryptographique maison. Les profils imposent TLS 1.3
min/max, AES-256-GCM, compression interdite, `route-noexec`, aucun `pull`,
plugin, script externe, management, bridge ou redirection de passerelle.

Les fichiers résident uniquement dans un nouveau sous-répertoire `LocalAppData`
du compte DEV, après contrôle de ses ACL existantes (compte courant, SYSTEM,
Administrateurs). `C:\LAB_ONLY` a été écarté avant création de clés parce que
ses ACL autorisaient d'autres comptes. Aucun droit n'a été changé. Les buffers
binaires exportés sont effacés au mieux ; les chaînes .NET temporaires ne
permettent pas une garantie de purge mémoire. Les clés, feuilles et profils
créés ont été supprimés dans chaque invité après les essais. Les journaux
runtime locaux assainis à l'export et leurs répertoires restent dans les
invités, sans clé privée, pour diagnostic ; aucun journal brut n'est en Git.
La suppression de fichiers n'est pas une garantie d'effacement forensique
et les checkpoints pré-tunnel ne contiennent pas ces nouvelles clés.

Le scénario `WrongServerPin` conserve les mêmes versions/options et remplace
seulement l'empreinte attendue par WPF par 32 octets nuls. Le natif observe
une erreur de vérification d'empreinte côté WPF ; aucune initialisation,
aucune adresse TUN dans les deux invités, zéro réponse ICMP, codes 1.
Le teardown et le retrait des règles sont vérifiés aussi pour ce négatif.
Ce test ne couvre pas mauvais pin client, expiration réelle après deux heures,
révocation, renouvellement, perte réseau, reprise après crash ou endurance.

## Primitive Windows livrée et commandes exécutées

`windows/Invoke-NativeTunnelLab.ps1` est un **banc opérateur concret Windows** :
contrôle des VM et du binaire, feuilles par API Windows/.NET, règles entrantes
UDP et ICMP limitées aux deux pairs/interfaces, lancement caché du vrai EXE,
lecture bornée du journal partagé, ICMP natif et fermeture par événement
global OpenVPN dédié. Le PID, l'heure de création et le chemin de l'image
doivent encore correspondre avant le signal d'arrêt. Les filtres exacts des
règles temporaires sont contrôlés avant retrait ; perte de propriété ou arrêt
non confirmé interrompt le nettoyage. Aucun arrêt par nom de tous les processus
ni arrêt de service n'est utilisé.

Le lecteur ouvre le journal avec accès **Read** et partage **ReadWrite/Delete**,
prend au plus le snapshot de longueur initiale (maximum 1 Mio), puis exporte
des indicateurs à vocabulaire fixe. Le partage ne confère aucun droit d'écriture.
`PING.EXE` est lancé par `ProcessStartInfo`, ses flux restent en mémoire et
son attente est bornée à dix secondes. Une erreur n'est jamais remplacée par
un résultat positif. Le banc retourne `Assessment=Incomplete` si sa collecte
ou son nettoyage échoue ; son code PowerShell seul ne vaut pas PASS.

`windows/Restore-NativeTapBaseline.ps1` est une **primitive native de retour**,
distincte : elle vérifie le baseline, l'ID VM, le GUID/index TAP, l'absence de
processus/adresse de tunnel et la topologie avant de rendre DHCP IPv6 à
`Disabled`. Elle ne supprime aucune route. Elle a été exécutée sur les deux
invités pour corriger le seul résidu trouvé par la comparaison complète.

Depuis la racine du worktree, avec deux `PSCredential` existants déjà chargés
en mémoire (aucun chemin ni contenu de credential dans le dépôt) :

```powershell
# Historique exact : numéros de tentative consommés, ne pas relancer tels quels.
$positive = & .\crates\kvp-openvpn\windows\Invoke-NativeTunnelLab.ps1 `
  -Scope LAB_ONLY -RunNumber 05 `
  -WpfCredential $wpfCredential -ServerCredential $serverCredential
$negative = & .\crates\kvp-openvpn\windows\Invoke-NativeTunnelLab.ps1 `
  -Scope LAB_ONLY -RunNumber 04 -Scenario WrongServerPin `
  -WpfCredential $wpfCredential -ServerCredential $serverCredential

# Exécuté après les essais ; les deux restaurations sont vérifiées nativement.
& .\crates\kvp-openvpn\windows\Restore-NativeTapBaseline.ps1 `
  -Scope LAB_ONLY -Side wpf -GuestCredential $wpfCredential `
  -BaselineJson .\lab\evidence\openvpn-windows-native-20261106\baseline-wpf.json
& .\crates\kvp-openvpn\windows\Restore-NativeTapBaseline.ps1 `
  -Scope LAB_ONLY -Side server -GuestCredential $serverCredential `
  -BaselineJson .\lab\evidence\openvpn-windows-native-20261106\baseline-server.json

# Vérification hors ligne de vrais relevés ; ne crée aucun trafic.
python .\lab\evidence\openvpn-windows-native-20261106\verify_evidence.py
```

Le positif final porte le SHA-256 exact du banc exécuté :
`694C23DC3237A39BE395C6C09C8ADE98645CB31737C76BFD47E0097A87E7D745`.
Le script de restauration est livré séparément ; le banc seul rend les
adresses/règles/clés, mais n'atteste pas le retour complet des réglages OS.
Le vérificateur compare les ensembles de relevés enregistrés : il vérifie
leur cohérence, sans authentifier indépendamment leur origine.

## Chronologie utile et retour final

| Tentative | Résultat enregistré |
|---|---|
| 01 | TLS 1.3 et initialisation TUN dans les journaux ; collecte interrompue par `IOException`, aucune preuve ICMP exploitable |
| 02 | Même interruption de lecture concurrente ; aucun PASS tunnel annoncé pour cette tentative |
| 03 | Lecteur de journal corrigé, positif natif TLS/TUN/ICMP 3/3 chaque sens, teardown ciblé réussi |
| 04 | Mauvais pin serveur rejeté ; aucun TUN/ICMP réussi ; vérification renforcée des filtres au teardown |
| 05 | Positif de la version finale du banc, 3/3 chaque sens et `NativeTunnelAndIcmpObserved` |
| Retour complet | Comparaison initiale détecte uniquement DHCP IPv6 TAP modifié ; restauration ciblée puis nouvelle lecture complète |

Le critère nouveau après les deux interruptions était une collecte du fichier
de journal ouvert en écriture par OpenVPN, puis le contrôle du nettoyage et
de l'évaluation de la version finale. L'erreur d'E/S concernait ce lecteur,
pas un refus d'exécution ni la stratégie `Restricted`. Aucune voie refusée
n'a été reformulée ou déplacée. Les traces de diagnostic de 01 ont été lues
après arrêt et exportées uniquement pour des marqueurs/DHCP non sensibles.

Les checkpoints neufs conservés sont :

| VM | Checkpoint `KVP-OPENVPN-PRETUNNEL-20261106` |
|---|---|
| WPF | `7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d` |
| Serveur | `90cdfe00-15ff-4113-8615-d5c66b6ace3b` |

Ils sont `Standard`, créés avant génération des feuilles, Secure Boot actif.
Ils n'ont pas été restaurés ; le retour effectué est ciblé, sans reboot ni
restauration de VM. Les anciens checkpoints et installations restent présents.
Les relevés `post-teardown-*` conservent le résidu DHCP avant correction ;
`restore-tap-dhcp-*`, `final-*` et `verification.json` documentent la suite.
Les comparaisons portent sur routes, adresses et états IP, adaptateurs,
services sélectionnés, champs collectés des règles/profils pare-feu et
empreintes des magasins observés. Les processus OS transitoires ne sont pas
prétendus identiques ; aucun processus de tunnel ne reste. Aucun profil
standard/auto-start n'est créé, aucune route par défaut ne reste.

## Tests et limites produit

- Banc Windows natif : positif deux fois avec ICMP documenté (03, 05),
  négatif pin serveur (04), arrêts, suppression des fichiers privés et
  restauration native du DHCP TAP ; aucune fixture utilisée pour ces résultats.
- Parseur PowerShell : scripts livrés sans erreur de syntaxe.
- Rust Windows GNU : **51 tests existants PASS**, `cargo fmt -- --check` et
  `cargo clippy --all-targets --all-features --locked -- -D warnings` codes 0.
  Chaîne préexistante LLVM-MinGW, PATH de processus et
  `RUSTFLAGS=-C link-self-contained=yes`, aucun réglage système.
  Ces tests mêlent API OS et doubles ; ils ne sont pas la preuve TLS/TUN DEV.
- Aucune modification du code Rust d'admission, des gates Windows, du service
  Kermaria, de WPF ou de l'API. Aucun `Connected` Kermaria inféré ou publié.
- Pas de supervision produit Windows, lancement atomique contenu de Community,
  contrôle complet des DLL/imports, management authentifié, grant signé,
  correspondance principal/organisation, ACL produit, révocation ou DNS.
- L'admin DEV et l'hôte de contrôle sont de confiance dans ce banc. Les contrôles
  de fichiers, chemins, PID et règles ne sont pas atomiques face à un admin
  hostile concurrent. Pas de garantie de cleanup après mort du contrôleur.
  Le pare-feu existant reste actif ; les règles ajoutées bornent l'essai,
  sans prétendre qualifier toute la politique de filtrage préexistante.
- OpenVPN reste un exécutable externe installé ; aucun code/binaire éditeur
  incorporé ou redistribué. La revue de licence/distribution produit reste ouverte.
- Aucune mutation du pilote de travail, de la production HOME.BZH, d'une GPO,
  d'ACL, d'ExecutionPolicy, de Secure Boot ou d'un paramètre Hyper-V global.
  Phase 10E suspendue. Les deux cibles de nettoyage refusées restent intactes.
