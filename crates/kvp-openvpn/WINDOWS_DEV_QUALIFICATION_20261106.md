# OpenVPN Community Windows — qualification DEV du 6 novembre 2026

> État historique de l'installation, antérieur à l'essai de tunnel : le
> [rapport natif distinct](WINDOWS_NATIVE_LAB_20261106.md) documente ensuite
> TLS/TUN/ICMP sur les deux mêmes VM DEV et ses propres contrôles de teardown.
> Le refus du collecteur WPF et les gates produit décrits ici restent en place.

**Installation et commande `--version` validées sur Windows 11 et Windows Server
2025 DEV privés. Admission fournisseur, TUN actif et tunnel VPN : NO-GO.**
Le collecteur de lecture natif est testé sur le serveur. Son chargement est
refusé par la stratégie Windows 11 ; ce refus est conservé.

## Révision et périmètre

Worktree `s12-openvpn-windows-dev-qual/source`, branche
`codex/s12-openvpn-windows-dev-qual`, créé depuis le pilote propre
`bc172098bc00fcb590c7ab50218c4aca9abd20ed`. Aucun fichier du worktree pilote
n'a été modifié. Les changements de cette livraison restent dans
`crates/kvp-openvpn/**` et les [preuves propres](../../lab/evidence/openvpn-windows-dev-20261106/README.md).
L'état est consigné ici à la place de modifier le bilan et le backlog globaux,
exclus du périmètre explicite de la mission.

Sources lues : `AGENTS.md`, `backlog/LOTS_CODEX.md`,
`docs/REPRISE_AGENT_PHASE10.md`, `docs/REPRISE_QUATRE_BLOCAGES_20261105.md`,
`docs/SPRINT12_5_12_7_RESULTATS.md` et l'état d'implémentation courant.
Le handoff `CODEX_NUIT_12_5_12_7_20261106.md`, absent du dépôt, a été retrouvé
dans le répertoire applicatif local KermariaVPN et lu. Son ancien HEAD
`4dca818` est historique ; la base de cette mission est bien `bc17209`.

Seules les deux VM nommées ci-dessous ont été modifiées, avec leurs checkpoints
et fichiers de laboratoire. Le MSI public a aussi été déposé
dans un répertoire de transfert propre à la tâche sur l'hôte. Aucun réglage
global Hyper-V, droit, GPO, réseau physique ou environnement de production
n'a été changé. Aucune opération CA/PKI précédemment refusée n'a été reprise.
Phase 10E suspendue. Aucun pilote Kermaria n'a été modifié ou installé.

La commande groupée de nettoyage du MSI de transfert sur l'hôte et du fichier
local contenant uniquement les références aux credentials existants a été
rejetée **avant exécution** par le contrôle automatique : `blocked by policy`.
Elle n'a pas été réessayée, déplacée ou reformulée. Ces fichiers restent hors
Git ; le contenu ou les chemins des credentials ne sont pas livrés. Le refus
ne précise pas quelle sous-opération l'a motivé. Les validations et le commit
ont ensuite été effectués sans suppression.

## Provenance avant installation

Cible figée : **OpenVPN Community 2.7.8-I002 amd64**, pas OpenVPN Connect.
Lors de la consultation, la page officielle affichait déjà **2.7.9-I001**,
publiée le 5 novembre. L'archive demandée 2.7.8-I002 reste disponible ; cette
qualification ne la présente pas comme la dernière version maintenue.

| Contrôle | Résultat observé |
|---|---|
| Téléchargement | [MSI officiel](https://build.openvpn.net/downloads/releases/OpenVPN-2.7.8-I002-amd64.msi), 5 922 816 octets |
| Signature détachée | [GnuPG officielle](https://build.openvpn.net/downloads/releases/OpenVPN-2.7.8-I002-amd64.msi.asc), vérification code 0, `GOODSIG` et `VALIDSIG` |
| SHA-256 MSI | `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F` |
| Empreinte primaire GPG | `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7` |
| Sous-clé de signature | `33DA8C9EAE0EAE8C73172C10822F6DF096D04874` |
| Authenticode MSI | `Valid`, OpenVPN Inc., certificat `32BF9F103192726DAA416FEF348066E5F2D831CF` |
| Chaîne / horodatage | DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 / DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 |

La clé publique provient de `keys.openpgp.org`. L'empreinte a été comparée à
deux publications séparées du serveur de téléchargement : le
[wiki de vérification](https://community.openvpn.net/Downloads/Verify%20signature)
et la [page de divulgation de sécurité](https://openvpn.net/vulnerability-disclosure-policy/).
Ce sont des canaux de publication distincts du MSI et du serveur de clés,
pas une affirmation d'autorités indépendantes d'OpenVPN.

GnuPG livré avec Git a d'abord échoué sur la syntaxe Windows de ses chemins,
puis sur le démarrage de son agent. Les chemins MSYS et `--no-autostart` ont
permis la vérification publique : aucune option n'a ignoré signature,
expiration, révocation ou vérification cryptographique. Le trousseau est propre
à la tâche. Les avertissements concernent d'anciennes sous-clés expirées et
l'absence d'ownertrust local ; `VALIDSIG` lie la signature à l'empreinte publiée.
La signature et le SHA-256 MSI ont ensuite été revérifiés sur l'hôte de transfert
et dans **chaque invité** avant `msiexec`. Aucun certificat de confiance n'a été importé.

La [page officielle Community](https://openvpn.net/community/) annonce la prise
en charge des éditions Windows depuis Windows 10, y compris Windows Server.
Cette déclaration éditeur est distincte des observations DEV de cette mission.

## Prévol, installation et observations natives

Hôte : `KERMARIA-SRV-01.home.bzh`. Les identités VM, génération 2, MAC, types
`Private`, stockage, checkpoints, Secure Boot et état invité ont été vérifiés
avant mutation. Les invités n'avaient aucune route par défaut, Community aux
emplacements standard, ni répertoire OpenVPN Connect contrôlé.

| Observation | VM Windows 11 | VM serveur |
|---|---|---|
| VM | `KVP-P10-WPF-NATIVE-20261105` | `KVP-P10-SERVER` |
| ID | `f3449f28-bf6d-44e1-9041-d376dcfae087` | `c31f4734-7a60-4851-8925-a4c70175a0e1` |
| Invité | `KVP-P10-WPF-05` | `WIN-A23GHFAEL9P` |
| OS natif | Windows 11 Professionnel, build 26200 | Windows Server 2025 Standard, build 26100 |
| Espace invité initial | 39,4 Gio | 47,5 Gio |
| NIC Hyper-V | 1, Private | 2, Private |
| Secure Boot avant/après | actif | actif |
| MSI | code **0**, aucun redémarrage demandé | code **0**, aucun redémarrage demandé |
| `openvpn.exe --version` | code **0**, Community **2.7.8** | code **0**, Community **2.7.8** |
| Bibliothèque annoncée | OpenSSL 3.6.5, LZO 2.10 | OpenSSL 3.6.5, LZO 2.10 |
| Services éditeur | OpenVPNService / OpenVPNServiceInteractive, Running / Automatic | identique |
| TAP | version 9.27.0.0, `oem1.inf`, PnP `OK`, problème 0 | version 9.27.0.0, `oem0.inf`, PnP `OK`, problème 0 |
| Interface TAP | index 10, Disconnected | index 14, Disconnected |
| DCO annoncé | `N/A` | `N/A` |
| Profils `.ovpn` dans config/config-auto | 0 | 0 |
| Processus `openvpn` après lecture | 0 | 0 |
| Routes par défaut après pose | 0 | 0 |

Sélection MSI explicite : `OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6`.
Ni GUI, lancement au logon, EasyRSA, OpenSSL CLI, exemples de configuration,
PLAP enregistré ni pilote DCO optionnel n'ont été sélectionnés. La présence
d'une DLL PLAP dans le payload n'implique pas son enregistrement. Les services
ont été créés/démarrés par le MSI, sans modification manuelle ultérieure.

L'exécutable installé sur les deux VM est signé `Valid` par OpenVPN Inc.,
SHA-256 `02D1F147E58DE4E12735D9D4614A40D69A87A4874928B962AA235264FA364EA1`.
La signature a été contrôlée avant la commande fixe `--version`, exécutée
depuis le répertoire `bin`. Aucun argument de profil, remote, dial, management
ou TLS n'a été fourni.

Sur les deux invités, le service noyau `tap0901` est `Running` / `Manual`.
`tap0901.sys` a le même SHA-256
`581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1`
et une signature Windows `Valid` de **Microsoft Windows Hardware Compatibility
Publisher**. Aucun service noyau DCO correspondant au filtre inspecté n'est
observé. Cette signature et le chargement TAP ne qualifient pas un datapath VPN.

La comparaison avant/après conserve toutes les routes existantes et les
services Kermaria/IKEEXT/RemoteAccess dans leur état initial. Windows a ajouté
**cinq routes locales sur la nouvelle interface TAP** dans chaque invité :
multicast/broadcast IPv4, préfixe et adresse link-local IPv6, multicast IPv6.
Il serait donc faux de dire que les tables de routes entières sont inchangées.
Aucune route VPN distante n'a été configurée par cette mission.

TAP présent et déconnecté n'est pas une preuve de disponibilité d'une session
TUN L3. Aucun TUN n'a été ouvert, aucune identité ou aucun profil n'a été créé,
aucun handshake ni trafic VPN n'a été tenté. Wintun et DCO ne sont pas qualifiés.

## Retour arrière VM-local

Les checkpoints antérieurs ont été conservés. Un checkpoint neuf
`KVP-OPENVPN-PREINSTALL-20261106` a été créé pour chaque VM :

| VM | ID neuf | Checkpoint antérieur conservé |
|---|---|---|
| WPF | `93168de6-02ad-4eb9-99fe-df7ca1ff79fe` | `68d7ed83-87e3-4aa1-b8e5-bc314889f922` |
| Serveur | `cf44943a-7782-4431-bf2e-49a087df5039` | `857fa01c-42d3-4a79-80bd-de1fe42c691f` |

Les deux snapshots produits sont `Standard` ; aucun paramètre CheckpointType
n'a été changé. Un témoin ajouté après chaque checkpoint a disparu après arrêt
normal, restauration par ID exact et remise en marche. Les credentials DEV
préexistants ont été acceptés après restauration, l'absence de Community,
Secure Boot et l'absence de route par défaut ont été contrôlés. Les services
initiaux ont retrouvé leur état observé. Cette preuve précède l'installation.

**État livré : les deux installations sont conservées pour revue.** Le rollback
après installation n'a pas été exécuté. Pour revenir au baseline qualifié,
contrôler identité et topologie, arrêter normalement **la seule VM concernée**,
restaurer son checkpoint neuf par l'ID ci-dessus, redémarrer si nécessaire et
refaire les lectures d'identité, services, cartes, routes et absence du binaire.
Cela retire aussi les fichiers propres à cette tâche dans l'invité et annule
ses changements postérieurs au checkpoint ; ne pas appliquer ce plan à une VM
ayant reçu d'autres travaux sans réévaluation. Aucun checkpoint ne doit être
supprimé dans cette livraison.

## Primitive concrète de lecture Windows

`windows/CommunityInventory.psm1` exporte
`Get-KvpOpenVpnWindowsInventory`. `windows/Get-CommunityInventory.ps1` fournit
la sortie JSON. Ce collecteur PowerShell Windows est autonome dans la crate ;
il n'est pas encore un adaptateur Rust ou un endpoint moteur.

```powershell
.\windows\Get-CommunityInventory.ps1 -Scope LAB_ONLY `
  -ExpectedSha256 <SHA256_EXE_VERIFIE>
```

Le collecteur ne lance pas le binaire. Il ouvre les images sans partage
écriture/suppression, borne leur taille à 128 Mio, lit l'entête PE et la machine,
calcule SHA-256 avec .NET, consulte Authenticode et les ressources de version.
Il exige des chemins locaux classiques, refuse traversées, ADS, UNC, reparse
points observés et répertoire Connect. Il lit aussi services, pilotes PnP
signés et adaptateurs via les API Windows. Les erreurs de collecte deviennent
`Unavailable`, jamais une liste vide réputée fiable. Aucun contenu de profil,
clé, credential, chemin de service ou diagnostic OS contenant des chemins
privés n'est envoyé dans le JSON.

Même avec le bon hash et une signature valide, le résultat reste
`Readiness=AdmissionDenied`, `LaunchEnabled=false`, `Connection=Unknown`.
Les blocages permanents couvrent provenance GPG du MSI non établie **par le
collecteur lui-même**, fermeture de la chaîne de dépendances non qualifiée,
management authentifié absent, lancement OpenVPN atomique non qualifié et
identité/profil autorisés non qualifiés. La preuve GPG manuelle de cette mission
ne transforme pas cette API consultative en autorité d'admission.

L'inventaire serveur lit réellement le produit `OpenVPN`, sa version ressource
`2.7.8.0`, six DLL voisines, les services éditeur et le TAP réel. La DLL de
messages `openvpnservmsg.dll` est `NotSigned` ; les autres DLL observées sont
signées OpenVPN Inc. ou Microsoft. Le hash MSI couvre la provenance du paquet,
mais cet inventaire de répertoire ne prouve ni les imports transitifs, ni le
chemin de chargement, ni le caractère exécutable de chaque DLL de ressources.
Aucune équivalence « toutes les dépendances sont approuvées » n'est produite.

**Refus Windows 11 :** `Import-Module` a été rejeté par Windows PowerShell,
stratégie effective `Restricted`. Aucune modification de stratégie, signature
locale, `ExecutionPolicy Bypass`, réexécution du module par ScriptBlock ou autre
voie sur cette VM n'a été tentée. Les relevés séparés de version et d'OS prévus
avant cet échec ont utilisé leurs commandes natives propres. Le serveur possède
déjà `RemoteSigned` et a accepté le module sur sa propre cible DEV ; cela ne
qualifie pas le collecteur Windows 11.

Limites : inspection des ancêtres non atomique face à leur substitution,
fichiers mappés/administrateur hostile non exclus, appels OS et revocation
Authenticode synchrones sans délai strict. Les handles sont fermés à la fin
de chaque lecture : aucun droit de lancement ni réservation durable n'en découle.
La présence d'une signature n'atteste pas une version à jour ou sans vulnérabilité.

## Tests et statut

| Vérification | Résultat | Portée |
|---|---|---|
| Test PowerShell local | 10 contrôles PASS | image système réelle pour 3 lectures, validation de scope et fichiers/chemins inertes ; aucun Community local |
| Test PowerShell serveur DEV | 20 contrôles PASS | les 10 précédents + 10 contrôles de Community réel, mauvais hash, refus d'admission, processus et routes avant/après lecture |
| Collecteur WPF | refusé | non qualifié ; stratégie intacte |
| `cargo test --all-features --locked` | 51 tests PASS | Windows GNU sur RDC-07 ; mélange de contrôles OS, fichiers inertes et backend de test existant, aucun nouveau tunnel |
| `cargo fmt -- --check` | code 0 | crate existante |
| `cargo clippy --all-targets --all-features --locked -- -D warnings` | code 0 | crate existante |

Chaîne Rust locale : `stable-x86_64-pc-windows-gnu`, LLVM-MinGW préexistant dans
le répertoire temporaire d'outillage Kermaria, `RUSTFLAGS=-C link-self-contained=yes`.
Les premières tentatives ont échoué faute de `gcc.exe` dans PATH, puis de
`libgcc`/`libgcc_eh` au link. Le PATH de processus et l'option Rust de link
autonome ont résolu ces erreurs ; aucun réglage système n'a été changé.
Les tests Linux opt-in ne sont pas exécutés par cette campagne Windows.

**GO limité :** installation du paquet figé, exécution `--version` sur les deux
OS DEV, inventaire consultatif réel sur le serveur et rollback préinstallation
démontré. **NO-GO :** collecteur WPF, TUN/TLS, provider Windows intégré,
admission signée, autorité indépendante, profil, révocation, ACL/routes/DNS
produit, reprise après crash, état `Connected`, redistribution et production.
Les gates Rust existants et la phase 10E restent inchangés.
