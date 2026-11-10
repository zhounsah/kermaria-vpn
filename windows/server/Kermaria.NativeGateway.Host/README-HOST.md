# Kermaria Native Gateway Host — intégration

Voir STATUS-HOST.md pour commandes, build et portée des preuves. Le runtime est uniquement SCM SYSTEM ; exception hors SCM limitée à `--prepare-baseline --config <fichier privé>`.

## Config et état

Config : DTO frozen `NativeGatewayRuntimeConfig` de Shared. Schema `kermaria-native-gateway-runtime-v1`, Mode `PREPRODUCTION_CANDIDATE`, ControlPort5093, PipeName explicite (ex. nom retenu parent KermariaVpnNativeGateway-v1), pools/gateways/ranges et réservations explicitement fournis. Aucun défaut réseau actif. WireGuardToolPath et WireGuardToolSha256 peuvent être vides ensemble : aucune génération de clés par CLI.

StateRoot doit exister avec propriétaire SYSTEM ou BUILTIN Administrators et accès uniquement à ces identités ; aucun reparse. Ancêtres verrouillés, TrustedInstaller admis seulement pour ancêtres, création de nouveaux enfants d'ancêtres admise, suppression/modification de l'existant par un tiers refusée. Le fichier config est privé aussi. DLL et outil éventuel sont vérifiés par hash ; seule la préparation les lit sans chargement.

Ne jamais effacer/anonymiser/initialiser à nouveau le ledger pour contourner un refus. `host-anchor.json` et `host-ledger.json` forment un couple vérifié, compteur/epoch64 checked. Toute interruption entre fichiers refuse la reprise. `host-wfp-intent.json` et `host-wfp-receipt.json` empêchent l'adoption après un crash entre création et reçu. `host-exclusive-protocol.json` conserve le reçu du gate de rôle. Les métadonnées de bail enregistrent contexte, stage sans secret et preuve native observée ; un bail non clos au restart impose récupération explicite ou refus, jamais un nettoyage supposé.

Le Host réutilise les ABI et plans de Policy. `RetainedWfpBackend` est une adaptation locale du backend qualifié avec entrée AttachExisting pour conserver la baseline au restart, sans modifier le projet Policy hors du scope Host. Il relit les reçus et DACL exacts ; aucune découverte/adoption par nom. Les deux filtres IPv6 PPP supplémentaires sont persistants et sauvegardés avec le reçu.

## Fichiers d'autorité à produire par le parent

Ils contiennent des métadonnées, aucun mot de passe. Utiliser la sérialisation web/camelCase des DTOs publics `HostAuthorityFiles.cs`, sous ACL privée, JSON UTF-8 sans BOM. Les noms/identités ci-dessous sont des champs à renseigner depuis les preuves, pas des valeurs par défaut.

### `native-rras-role-owner.json`

DTO `HostRoleOwnershipFile` :

- Schema = `kermaria-native-host-role-owner-v1` ; Mode = `PREPRODUCTION_CANDIDATE`.
- ServerMachineId, Organization, Hub identiques au runtime.
- OwnershipId : identifiant du déploiement autorisé du rôle candidat ; MaxNativeLeases =1.
- IkeDeviceName, L2tpDeviceName : noms EXACTS MPR approuvés. Aucun rôle de production tiers ne peut être adopté.

Le gate Carson n'exécute que son script fixe : réglage des ports, snapshot crypto avant/après, relecture MPR. Il conserve sa quarantaine sur résultat ambigu. Pas de shell ou chemin fourni par le client.

### `l2tp-native-port-policy.json`

DTO `HostL2tpPortPolicyFile` : Schema = `kermaria-native-host-l2tp-port-v1`, ServerMachineId du runtime ; DeviceType, MediaName, DeviceName issus de l'inventaire natif L2TP approuvé. `RrasRoleSnapshotHelper.SelectExactPolicy(snapshot, approvedDeviceName)` aide le parent. Ne pas fabriquer les libellés anglais/localisés depuis l'IP ou le protocole demandé.

### `ike-machine-principals.json`

DTO `HostIkePrincipalMap` : Schema = `kermaria-native-host-ike-principals-v1`, ServerMachineId du runtime, Entries[] de `HostIkePrincipalEntry`.

Chaque entrée lie Organization, Hub, ClientId, MachineId client, SubjectSid utilisateur et ClientCertificateSha256 au Domain/MachineSamAccount réellement autoritatifs (compte machine terminant par `$`), SourceRecordId du registre d'enrôlement/AD et ExpiresAtUTC couvrant le contexte. Le lookup exact refuse l'absence/ambiguïté. Ce fichier est lu par le service, pas fourni dans un corps HTTP. Une IP ou un SID utilisateur ne donne jamais le compte machine attendu.

## RPC local

Un message par connexion, UInt32 LE longueur 1..131072, JSON Shared strict sans doublon insensible à la casse. Client broker doit choisir un niveau d'impersonation permettant d'identifier son token local SYSTEM (Identification/Impersonation), pas Anonymous. Le serveur révoque l'impersonation avant tout effet. Admin local peut lire status, mutations SYSTEM uniquement. Network/Anonymous refusés par DACL ; aucun serveur RPC réseau.

Opérations : status/open/confirm/renew/close/prepare-shutdown. Status accepte LeaseId vide et aucun contexte/adresse. Open exige Context, LeaseId concordant et aucune IP de confirmation. Confirm/Renew exigent Context renouvelé et ClientIp/LocalIp pris du socket HTTP par le parent ; TransportClientIp conserve l'IP physique initiale. Close nettoie aussi un stage non confirmé avec LeaseId seul ; le parent vérifie son enveloppe signed stage/lease avant le RPC. Les erreurs sont bornées, jamais le matériel secret.

State ready uniquement après baseline intacte, rôle SCM/natif, NAT présent/actif, certificat et sonde SDK effectifs. Ce n'est pas une preuve de connexion client. Open est limité à une seule lease native globale ; un deuxième protocole/client reçoit `native-capacity-one-lease`. Confirm doit atteindre la gateway native déclarée, jamais l'adresse physique comme substitut.

Stage :115s maximum ; bootstrap TCP5093 seul pour≤55s, extension dans la fenêtre uniquement quand crypto authentifiée et observée. Active :60s maximum ; renouveler avant échéance avec politique/identité identiques ; changement = fermeture et nouveau stage. Les timers sont monotones et le transport est fermé après perte des gates/preuves. Le NAT emprunté et ancien service/Wintun ne sont ni reconfigurés ni supprimés.

## Séquence parent

1. Installer les fichiers/config/ACL et arrêter le rôle candidat RemoteAccess (pas l'ancien service Kermaria).
2. Exécuter en SYSTEM `app\Kermaria.NativeGateway.Host.exe --prepare-baseline --config runtime.json`, exiger sortie0 et reply baseline-prepared.
3. Appliquer les helpers de rôle/pools/crypto autorisés, démarrer RemoteAccess, collecter les marqueurs approuvés et écrire les fichiers d'autorité.
4. Installer le nouveau service sous LocalSystem, binPath `"<app>\Kermaria.NativeGateway.Host.exe" --config "<runtime.json>"`, nom `KermariaVpnNativeGateway`. Démarrer ce service ; le Host n'adopte que sa baseline préparée par reçu et ouvre le pipe quand initialisé.
5. Parent API vérifie Success/State ready, puis réalise son essai pilote user Kerberos5090 → machine mTLS5093 → stage → crypto → confirm sur IP tunnel. Aucun grant LAN sur simple connexion RAS/WG/IP.
6. Avant mise à jour/arrêt, RPC prepare-shutdown puis arrêt SCM. Permis fermés avant transports, rôle remis à zéro port par reçu exact, baseline deny persistante conservée. Ne pas utiliser une purge globale WFP ou un reset du journal comme rollback.
