# Kermaria VPN — intégration multiprotocole du 13 novembre 2026

## Résultat et périmètre

**Intégration logicielle livrée et compilée ; WireGuard requalifié nativement avec les nouvelles observations communes et le gestionnaire DNS. La recette complète du produit Kerberos → service installé → passerelle Windows → droits réseau reste ouverte.** Cette livraison n'annonce donc pas que les trois protocoles sont prêts à être utilisés en production depuis le client installé.

Worktree : `.codex/worktrees/v08-multiprotocol`, branche `codex/v08-multiprotocol-20261113`, base `3fb95089`. Aucun merge vers main, MSI, publication, déploiement SRV-24/25, réseau CultureVap, fichier Web/WPF, pilote KVD2 ou VM NDIS080 modifié. Les mutations distantes sont limitées aux fichiers temporaires de transfert et aux ressources propres du banc dans deux VM de protocoles existantes ; aucune configuration Hyper-V ou de réseau hôte changée.

Le dépôt principal reste sur `47346a82`. Le worktree source `v0.7` reste sur `3fb95089`, avec les mêmes 37 fichiers suivis modifiés et le même diffstat de 446 insertions / 76 suppressions observés au début et à la fin. Ses fichiers non suivis et modifications locales n'ont pas été importés, déplacés, réécrits ou supprimés par ce lot. L'état de livraison est indépendant de ces modifications. Voir `evidence/multiprotocol-20261113/source-preservation.json`.

## Moteurs réutilisés

| Protocole | Moteur existant conservé | Intégration et preuve |
|---|---|---|
| Kermaria QUIC/TLS | `L3ActiveSession`, Wintun et transports existants | Adaptateur d'observation commun ajouté ; protocole et secours interne QUIC/TLS conservés. Pas de nouvelle campagne de trafic QUIC. |
| IKEv2 | Windows RAS, `WindowsRasEngine` | Profil, identité, droits signés, session native et chemin Kerberos déjà présents à la base. Observations communes et classification de perte ajoutées. 96 contrôles RAS locaux ; connexions réelles conservées du 10 novembre. Pas de nouveau positif RAS le 13 novembre. |
| L2TP/IPsec | Windows RAS avec IPsec obligatoire | Même supervision commune ; validations de PBK, authentification, SA IPsec et certificat existantes conservées. Aucun mode L2TP en clair ajouté. Même limite de qualification actuelle qu'IKEv2. |
| WireGuard | API officielle WireGuardNT 1.1 | Deux cycles réels Windows ↔ Windows sur le code `e3777082`, avec observation native, trafic aller/retour, déconnexion, nouvelle connexion, retrait du droit et nettoyage ; configuration/retrait DNS IPv4 natifs testés. |
| SSTP | Inspecteur et cycle de vie expérimental `Kermaria.Sstp` | Activation volontairement désactivée ; 17 + 41 + 18 contrôles sur fixtures passent. Aucun fournisseur actif commun ni connexion SSTP revendiqué. |
| OpenVPN | `kvp-openvpn` et banc Community externe | Preuve native du 6 novembre : TLS 1.3, AES-256-GCM, TUN, ICMP 3/3 chaque sens, mauvais pin refusé. Ce banc opérateur ne fournit ni admission ni session produit Kermaria. Catalogue explicite `external_lab_only`. |

Les [preuves natives du 10 novembre](../lab/evidence/native-protocols-20261110/README.md) portent sur `dd7dfcfd`, six cycles client Windows Server 2025 ↔ Linux isolé. Leur révocation porte sur le droit local Kermaria signé ; elle n'est pas une révocation de certificat par CRL. Le candidat MSI 0.7.0 et sa publication historiques ne qualifient pas les nouvelles sources de ce lot.

## Composants et commits

| Commit | Contenu |
|---|---|
| `43190fa1` | Commit commun de service/contrats : DTO de session et disponibilité, consultations IPC, adaptateurs des quatre fournisseurs, état récent lié à la demande, bootstrap mTLS corrigé, tests communs et projet exécutable des tests gérés existants. |
| `15cfcf64` | Perte de handle/session RAS établie classée en connectivité ; erreurs d'identité non reclassées ; quatre contrôles supplémentaires. |
| `cccc0107` | Liaison de la confirmation à l'interface native, relecture effective d'IP_UNICAST_IF et contrôle natif Winsock sans paquet. |
| `15117bef` | Banc côte à côte utilisant `NativeClientSession`, clés WireGuardNT protégées DPAPI, deux cycles et refus réels du magasin signé, transfert authentifié et retrait ciblé. |
| `e3777082` | Traitement conservateur des trois DNS de découverte Windows, refus des autres DNS IPv6 et des adresses IPv6 routables ; preuve native de configuration et retrait DNS. Dernier commit modifiant le code exécuté par la recette finale. |

Le commit de clôture ajoute les preuves, leur validateur, la procédure locale, ce rapport et les états d'implémentation. Le manifeste des binaires et celui des sources identifient le code testé ; les changements documentaires ultérieurs ne sont pas présentés comme une nouvelle compilation.

Les composants `Kermaria.NativeGateway.Host`, `.Transport`, `.WireGuard` et `.Policy` de la base sont conservés et testés localement. Ils ne sont pas redéveloppés et ne sont pas déployés par cette mission. Leur contrainte existante « One native lease », tous protocoles confondus, reste applicable.

## Contrat commun et correctifs fonctionnels

Le [contrat d'intégration pour le responsable Web/WPF](CONTRAT_SESSIONS_MULTIPROTOCOLE_20261113.md) définit les opérations `SessionStatus` et `ProtocolStatus` du pipe existant et les DTO `VpnSessionSnapshot`, `VpnSessionObservation`, `VpnProtocolAvailability`.

L'observation associe demande, protocole établi, transport, profil, SID, organisation, hub, GUID/index de carte, IP, préfixes autorisés, routes et DNS observés, DNS autorisés, échéance/révision disponibles, compteurs et poignée de main native. Elle reste absente sans preuve. Les anciennes opérations IPC et les anciens profils Kermaria sont conservés. Les observations d'un autre SID sont refusées hors SYSTEM. Aucun secret ni message brut d'exception n'est ajouté au contrat.

Le catalogue distingue le code compilé, la présence du payload, la configuration, l'autorisation de la session et la passerelle observée. En dehors d'une session correspondante et récente, les deux derniers états restent `unknown`. La présence d'une DLL ne prouve pas un moteur installé et chargé correctement. Les implémentations expérimentales SSTP/OpenVPN n'entrent pas dans la sélection active.

Deux blocages du chemin géré ont été corrigés :

1. Le client attendait de l'ICMP avant la confirmation, mais `NativePolicyPlan.BuildBootstrap` n'autorise que TCP/5093. La confirmation mTLS utilise désormais la carte native, provoque l'échange chiffré initial, valide le bail signé puis recontrôle protocole/index/IP/négociation. La socket est liée à la source et à l'index avec IP_UNICAST_IF ; la route et la valeur réellement relue sont contrôlées. Aucun ICMP ni accès LAN supplémentaire n'est ajouté au bootstrap WFP.
2. Windows énumère les valeurs de découverte `fec0:0:0:ffff::1`, `::2`, `::3` sur une carte sans DNS IPv6 configuré. Le contrôle DNS IPv4 les distingue des résolveurs configurés, conserve l'observation brute, refuse tout autre DNS IPv6 et toute adresse IPv6 routable. Les droits DNS signés restent inchangés. Aucune protection IPv6 n'est désactivée. [Comportement DNS documenté par Microsoft](https://download.microsoft.com/download/9/4/6/946958ef-7b86-4ddc-bfdb-c7ed2af4ce51/tcpip_fund.pdf), [ordre des octets d'IP_UNICAST_IF](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options).

Le superviseur reste unique. Les reprises conservent le même profil et le même protocole. Un refus d'identité/autorisation ne devient pas une erreur de connectivité et n'entraîne aucun repli vers un autre moteur. Les pertes RAS établies peuvent suivre la politique de reprise bornée existante ; cette classification est testée, pas qualifiée par une nouvelle coupure réseau RAS.

## Recette native finale

Les deux VM existantes restent sur le switch privé `KVP-SPEED8` (`610823e6-33aa-49dd-9772-bb9251439b64`) :

- Client : VM `d65dce9c-1f70-4285-b57d-f2cbeb847b72`, invité `KVP-SPEED8-CLI`, UUID `ad8b4d49-9fc3-420a-885f-636d2980675c`.
- Passerelle Windows : VM `453abdbd-cfe2-4d26-8db5-ba168b248606`, invité `KVP-WIN-GW`, UUID `2d11909a-9584-46b7-9903-40ec3dc5bb72`.

La campagne finale du 13 novembre vers 01 h 00–01 h 01, heure de Paris, exécute le chemin client `NativeClientSession` du commit `e3777082`. Le profil, l'autorité et les marqueurs sont placés dans un magasin privé distinct ; les profils et services déjà installés ne sont pas remplacés. Les clés privées sont générées par WireGuardNT et stockées sous DPAPI machine ; seules les clés publiques sont échangées. Le SDK est vérifié par SHA-256 et signature Authenticode `Valid` dans chaque invité.

Résultats : deux connexions avec deux GUID de carte et deux identifiants de tentative distincts, IP `10.254.86.2`, route de pair `/32`, poignée de main récente et compteurs kernel dans les deux sens. Chaque cycle réussit trois sondes clientes ; les observations de passerelle contiennent des séries 3/3 pendant la durée de chaque session. Le premier ferme normalement ; le deuxième ferme après remplacement du droit signé par un document invalide. Les refus de SID, d'organisation et de protocole sont constatés avant l'activation. Les codes des processus client et passerelle sont zéro.

Le gestionnaire DNS commun applique réellement `10.254.86.1` sur la seule carte éphémère, relit sa présence, puis retire sa configuration et confirme l'absence de DNS IPv4 configuré avant la fermeture. Il s'agit d'un test de configuration/retour arrière : aucun serveur DNS ni résolution de nom n'est qualifié par ce scénario. Le profil LAB_ONLY ne reçoit pas implicitement de droits DNS produit.

Preuves publiques sous `docs/evidence/multiprotocol-20261113/` :

- `native-final-collect.json` : sorties natives client/passerelle, observations, tâches et état réseau final.
- `native-final-validation.json` : contrôle des deux cycles, du trafic inverse dans leur durée, des trois refus, de la révocation, du DNS et du nettoyage.
- `native-final-binaries.json`, `stage.json`, `source-manifest.json` : commit, version informative, empreintes des binaires et du paquet transféré.
- `native-preflight.json`, `native-postflight.json`, `network-preservation.json`, `cleanup.json` : identité, isolation, état et retrait des ressources.

Les traces intermédiaires sont conservées séparément et ne sont pas additionnées aux deux cycles finaux. Le validateur contrôle la cohérence des captures ; il ne crée aucun trafic et ne suffit pas à authentifier leur provenance indépendamment du transfert et des empreintes.

## Tests locaux

| Contrôle | Résultat et nature de preuve |
|---|---|
| ServiceHost Release | Compilation, zéro erreur / avertissement. |
| Sessions communes | 105 assertions sur fixtures : liaison profil/organisation/hub, copies, absence de preuve, expiration, refus de divergence, bootstrap et DNS. |
| RAS | 96/96 contrôles ABI, validations, états et erreurs ; aucun dial dans ce banc. |
| WireGuard | Tests ABI, préfixes, configuration et observations réussis ; doubles distincts des connexions ci-dessus. |
| Droits natifs LAB_ONLY | 22 contrôles de signatures, identité, échéance et droits. |
| Droits natifs gérés | 94 assertions ; projet de test désormais exécutable explicitement. |
| Sélection / régression agent | Matrice des 16 sélections, compatibilité historique, IPC et contrôleur réussis. |
| Winsock | API Windows réelle : option IP_UNICAST_IF appliquée/relue sur loopback, deux index divergents refusés ; aucun Connect/Send. |
| Passerelle Host | 54 assertions avec fournisseurs réseau/WFP simulés, DPAPI Windows réel. |
| Passerelle Transport / WireGuard | 79 / 12 contrôles locaux, sans nouvelle session de la façade serveur. |
| Politique WFP | Plan, bootstrap 5093, expirations/révocation et refus sur doubles ; aucune nouvelle campagne WFP native. |
| API native | Politique/corrélation Kerberos et plan IPv4 de hub testés localement ; pas d'authentification Kerberos réelle par ces tests. |
| SSTP | 17 inspections + 41 cycles de vie + 18 routes sur fixtures ; activation toujours désactivée. |

Les sorties détaillées `.txt` sont conservées avec leur portée. Aucun build WDK, nouvel essai NDIS, nouveau MSI ou test d'interface n'est revendiqué.

## Performances disponibles

Les mesures conservées du [banc du 10 novembre sur deux invités de 8 vCPU / 4 Gio](../lab/evidence/srv01-speed8-20261110/README.md) donnent les médianes TCP utiles suivantes, trois passages de quinze secondes par direction :

| Protocole | Client → serveur | Serveur → client |
|---|---:|---:|
| WireGuard | 1 551,35 Mbit/s | 2 865,15 Mbit/s |
| IKEv2 | 571,64 Mbit/s | 638,87 Mbit/s |
| L2TP/IPsec | 324,75 Mbit/s | 273,69 Mbit/s |

Ces résultats portent sur Windows ↔ Linux et les anciens binaires du banc, pas sur cette passerelle Windows ni sur les nouvelles lectures d'observation. La campagne actuelle ne mesure ni débit TCP/UDP ni RTT statistique. Les pings sont une preuve de trafic, pas un benchmark de latence. Aucune extrapolation WAN ni validation de performance des nouvelles sources.

## Limites et travail restant

1. **Chaîne gérée complète non qualifiée.** Les tests réels ci-dessus utilisent une délégation LAB_ONLY signée, pas la chaîne Kerberos d'un utilisateur → API → mTLS → Host/WFP → renouvellement. Un laboratoire Kerberos/AD isolé et ses autorités ne sont pas identifiés dans le périmètre confirmé ; une demande de cible a été laissée à l'utilisateur. Aucun recours à SRV-24/25 pour combler ce manque.
2. **PKI RAS du banc ancien expirée.** Le prévol constate les feuilles `KVP-NATIVE-LAB` / `vpn-gw.lab.invalid` expirées depuis le 11 novembre. Elles ne sont ni ignorées ni renouvelées implicitement dans une autre PKI. Les preuves du 10 novembre restent historiques. Il faut rétablir une autorité de laboratoire et ses mécanismes de révocation, puis qualifier IKEv2 et L2TP avec la chaîne gérée finale.
3. **Qualification cycle de vie ouverte.** Panne réseau et reconnexion automatique réelle, panne/redémarrage SCM, redémarrage Windows, installation/désinstallation MSI, refus de certificats expirés/révoqués et refus interorganisation côté passerelle finale ne sont pas validés par cette campagne. La nouvelle connexion après fermeture normale ne vaut pas un test de coupure.
4. **DNS et routes.** Application/retrait DNS et route de pair WireGuard observés ; résolution réelle d'un nom, DNS/ACL de LAN signés et routes des deux RAS restent à qualifier dans la chaîne complète. IPv6 opérationnel n'est pas fourni par ces profils IPv4.
5. **Passerelle native.** Capacité existante limitée à un bail natif global, avec garde-fous de rôle/ports/WFP ; nouveau Host/facades non déployés. Les modifications locales non commitées du worktree `v0.7` restent à intégrer par leur responsable, avec leurs preuves propres.
6. **SSTP/OpenVPN.** Ils ne deviennent pas opérationnels parce qu'un moteur partiel ou externe existe. Leur admission, leur adaptateur actif et leur qualification restent à réaliser après les trois priorités. Aucun `Connected` produit simulé ne les remplace.

## Licences et provenance

RAS/SSTP réutilisent les composants du système Windows ; aucun moteur Microsoft n'est recopié dans cette livraison. WireGuard utilise la DLL officielle et son API publique existante : le projet distingue la [licence des binaires précompilés](https://git.zx2c4.com/wireguard-nt/plain/prebuilt-binaries-license.txt) des licences du code source. Le packaging existant exige le fichier `LICENSE.txt` du SDK ; cette mission ne crée pas un nouveau paquet distribuable. La [documentation officielle d'intégration](https://www.wireguard.com/embedding/) décrit aussi le service embarquable et WireGuardNT ; le moteur existant n'a pas été remplacé.

Le banc OpenVPN utilise un exécutable Community externe. Son [COPYING officiel](https://github.com/OpenVPN/openvpn/blob/master/COPYING) indique GPLv2 et ses exceptions/composants ; aucun exécutable OpenVPN n'est incorporé ou redistribué par ce lot. Le module Rust Kermaria reste déclaré `UNLICENSED` dans son propre Cargo.toml. L'inventaire complet et la revue des conditions de distribution du futur produit restent distincts de ces essais.

## Recette reproductible

Depuis le worktree, sous PowerShell 7 / Windows avec le SDK .NET 10 :

```powershell
./scripts/Test-Multiprotocol.ps1 -OutputDirectory "$PWD/docs/evidence/recette-locale-nouvelle"
python lab/native-protocols/validate_multiprotocol_proof.py --evidence docs/evidence/multiprotocol-20261113/native-final-collect.json --output "$PWD/docs/evidence/verification-nouvelle.json"
```

La première commande compile et exécute les contrôles locaux ; la seconde vérifie les captures acquises, sans nouvelle connexion. Le répertoire local demandé doit être neuf et rester sous le worktree.

Pour un nouveau test natif : vérifier d'abord les UUID, le switch privé et l'absence de travail concurrent. `Get-MultiprotocolPreflight.ps1` accepte le chemin du PSCredential DPAPI et une destination publique de prévol. Ne jamais fournir le secret dans les arguments ou le chat. Publier `Kermaria.NativeLab` self-contained vers un répertoire `artifacts/` du worktree, archiver uniquement son application, puis utiliser `Invoke-MultiprotocolLab.ps1` avec ce chemin d'identifiant protégé : `Stage`, `Keygen`, `Exchange`, `Listen`, `Client`, `Collect`, `Close`, `Collect`, `Cleanup`.

Les tâches sont asynchrones : attendre les deux codes de keygen zéro avant l'échange, puis le code client zéro avant la fermeture de la passerelle ; relire les sorties et les états, sans arrêter une tâche de force. Les racines, tâches et règles existantes sont refusées ; ne pas supprimer un marqueur de préexistence pour forcer un nouveau lancement. Valider les nouvelles captures avant `Cleanup` et conserver les preuves finales hors du répertoire temporaire invité. Les UUID et adresses sont des paramètres fixes du banc LAB_ONLY, jamais des valeurs par défaut actives du produit.

La recette de la chaîne gérée doit ensuite utiliser un laboratoire d'identité isolé, une PKI fraîche et les mêmes profils/hubs autorisés. Pour chaque protocole : confirmer mTLS sur la carte native, vérifier l'autorisation et le protocole effectif, tester trafic LAN aller/retour et DNS réel, identités/certificats/réseaux interdits, coupure et reprise, révision/révocation des droits, puis arrêt/désinstallation et absence des seules ressources possédées. Ne pas transformer les preuves locales ou historiques de ce rapport en validation de cette étape encore manquante.

## Nettoyage et coexistence

Les processus du banc ferment normalement. Les tâches, règles ICMP/UDP, clés DPAPI, magasins de profils propres, applications et archives temporaires invitées sont retirés uniquement après preuve de leur fermeture. Les deux VM restent dans leur état d'alimentation initial. La recette n'arrête aucun service Kermaria préexistant.

Sur la passerelle, les adresses/routes IPv4 comparées sont identiques. Les métadonnées des profils préexistants restent identiques sur les deux invités. Sur le client, le contrôle final relève le remplacement de l'APIPA de l'interface préexistante 20 par `10.254.88.2/30` et trois routes associées, ainsi que l'apparition des services `KermariaVpnService` et `KermariaVpnTrayManager`. Le banc n'emploie que `10.254.86.1/.2`, ne crée aucun service SCM et n'attribue pas cette adresse en `.88`. L'origine de ces mutations parallèles n'est pas démontrée par ses preuves ; elles sont conservées. Aucun retrait n'est tenté pour fabriquer une égalité globale du baseline. Ce rapport ne revendique donc pas un environnement client entier strictement inchangé malgré le travail concurrent.

Les sorties locales temporaires du lot sont nettoyées après conservation des sources, captures et empreintes. Aucun MSI existant ni ressource d'une autre campagne n'est supprimé. La récupération d'espace du lot est enregistrée séparément dans les preuves de nettoyage.
