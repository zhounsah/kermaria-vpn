# Kermaria VPN 0.8 — tunnel Speed8 et reconnexion WSS

Qualification du 12 novembre 2026. Heures des preuves en UTC ; heure de Paris = UTC + 1.

## Résultat obtenu

**Tunnel L3 QUIC chiffré réellement établi entre les deux VM autorisées.** Le client reçoit sa configuration par WSS mTLS, confirme la révision 1 appliquée, installe son adresse Windows et échange ICMP, TCP et UDP avec le pair. Le build qualifié du client et du pair provient de **`35542820`**. La configuration L3 signée a été renouvelée jusqu'au **12 novembre 2026 à 19:55:43, heure de Paris**, pour ce laboratoire borné.

Le canal WSS se reconnecte sans redémarrage du service client après coupure temporaire et après redémarrage du contrôleur. Les mesures ci-dessous passent par les adresses du tunnel. Le débit direct du vSwitch n'est pas utilisé comme débit VPN.

Le pair livré est un programme **LAB_ONLY** Windows compatible avec le protocole KVP3 de l'agent, limité à cette paire de machines, ces identités et ce sous-réseau. Il n'est pas une nouvelle qualification du serveur Rust complet, du MSI, du L2 ou d'un routage vers les VLAN HOME.BZH.

## Périmètre et état initial

- Worktree : `.codex/worktrees/managed-adapters`, branche `codex/managed-adapters-20261111`, HEAD initial `f9ed9a54`.
- Hôte : `KERMARIA-SRV-01.home.bzh`. VM cliente : `KVP-SPEED8-CLIENT-20261110`, SMBIOS `AD8B4D49-9FC3-420A-885F-636D2980675C`. Contrôleur : `KVP-MANAGED-CTRL-LAB`, SMBIOS `28A326A2-2BB1-4480-899E-71825C2B9405`.
- vSwitch `KVP-SPEED8` observé **Private**, une carte Hyper-V par VM. Transport `198.18.10.1/.2`, WSS `198.18.10.1:5089`, QUIC `198.18.10.1:4438/UDP`.
- Ressources observées : client **8 vCPU / environ 4 Gio**, contrôleur **4 vCPU / environ 4 Gio**. Elles sont conservées entre les comparaisons.
- Initialement : service Tunnel Running et WSS online, mais `desired=null`, `applied=null`, aucun profil L3 installé. Aucun relais Kermaria n'était installé en service sur le contrôleur.
- Les modifications préexistantes du Web, des tests partagés et de `docs/ETAT_IMPLEMENTATION.md` ont été conservées. Aucun accès au contenu du worktree Claude, merge vers main ou remplacement de ses MSI/WDK.

## Chemin de données et autorisation

Le relais Rust `kvp-server-lab` attend une clé privée PKCS#8. Il ne peut donc pas réutiliser directement la clé AD CS non exportée du magasin Windows dans cette mission. Le pair Windows `lab/speed8-quic-peer` emploie `System.Net.Quic`, TLS 1.3, ALPN `kermaria/3`, l'admission KVP3 et les codecs existants. Sa clé TLS reste dans `LocalMachine\My`.

Les deux certificats existants et la racine existante sont réutilisés. La politique du pair et l'autorisation client sont signées avec la clé ECDSA existante du contrôleur, au format standard P1363. L'autorisation client couvre le hachage du profil L3 complet, l'organisation, le hub, le SMBIOS, le certificat contrôleur épinglé et une échéance. Le client vérifie aussi la chaîne et la révocation en ligne. Le pair contrôle l'identité client exacte, son SAN DNS, son pin, l'usage client, la chaîne et la CRL.

Le document `DesiredConfiguration` est transmis par le canal WSS mTLS existant. La signature portable vérifiée côté client porte sur **le profil d'accès L3**, pas sur tous les noms et permissions de ce document administratif. La signature séparée de `desired.json` est conservée dans le laboratoire ; le worker existant ne la vérifie pas. Les adresses du profil administré doivent correspondre au profil d'accès ; les routes, DNS et modes non autorisés sont refusés par les contrôles existants.

Configuration effective :

| Élément | Valeur |
|---|---|
| Organisation / hub | `org-lab` / `speed8-l3` |
| Tunnel | `10.254.88.0/30`, pair `.1`, client `.2` |
| Carte administrée | `88111111-1111-4111-8111-111111111111`, génération 1 |
| GUID Windows client | `3e9ec6e2-401e-603d-e229-72b74eaf3e7d` |
| Nom Windows | `Kermaria Speed8 L3` |
| Profil / révision | `speed8-l3` / 1 |
| MTU IPv4 | 1500, appliqué et confirmé automatiquement |
| Routage | Réseau directement connecté `/30`, aucune route par défaut ajoutée |
| DNS | Aucun DNS demandé ; DNS des interfaces initiales conservés |
| Admission | Port logique 801, VLAN logique KVP3 88, MAC/IP de la paire contrôlées |

Le VLAN 88 est une attribution logique du protocole. Aucun VLAN physique ou Hyper-V n'a été créé. Le réseau `198.18.90.0/30` déjà présent sur la carte de transport n'a pas été utilisé pour le tunnel.

## Résultats natifs et preuves

Les preuves canoniques sont dans [`lab/evidence/speed8-tunnel-20261112`](../lab/evidence/speed8-tunnel-20261112).

- `final-controller-observation.json` : WSS online, configuration désirée/appliquée révision 1, interface Windows présente et session connectée. L'affichage administratif seul n'est pas utilisé comme preuve.
- `qualified-functional-Client.json` et `qualified-functional-Controller.json` : **ICMP 3/3 par sens**, TCP **32 768 octets dans chaque sens avec écho et empreinte vérifiés**, UDP **8/8 par sens**. Le routage automatique des sockets sélectionne bien `10.254.88.1/.2`.
- Derniers ICMP : **1 ms** affichée dans chaque sens, TTL 128. Les huit RTT UDP applicatifs par sens sont conservés dans les fichiers de preuve ; ils incluent le traitement des processus d'écho.
- `qualified-disconnect-cleanup.json` : après déconnexion confirmée, **zéro adresse `10.254.88.2`, zéro route `/30`, MTU initial 65535 restauré**, aucune route par défaut. Reconnexion ensuite réussie avec MTU 1500 et nouveaux échanges natifs.
- `quic-qualified.pcapng` : **367 paquets**, tous sur le transport IPv4 `198.18.10.1/.2`, port UDP 4438, bit fixe QUIC présent ; capture de la fermeture, de la nouvelle connexion et des échanges fonctionnels. SHA-256 : `a488cc121685380aad5494161b56fbbcc3bcd77e6d222540a3ba789f522245d4`.
- `qualified-capture-analysis.json` : contrôle reproductible des en-têtes externes. Cette analyse ne déchiffre pas QUIC ; l'argument de chiffrement associe la capture externe aux vérifications TLS 1.3/ALPN/certificats et à l'admission native du pair.
- `final-state-Controller.json` : journaux du pair avec admission, validations de certificat et compteurs TX/RX réels. Les compteurs de la campagne sont également conservés dans le laboratoire.
- `artifacts.json` et `qualified-network-*.json` : sources, empreintes des artefacts et des DLL réellement chargées. Les captures et mesures initiales restent distinctes du build qualifié.

## Reconnexion WSS : causes et essais

**Attente de poignée de main non bornée.** Le client utilisait seulement le jeton de fin du service. Un serveur TCP silencieux pouvait empêcher la prochaine tentative. Le délai est désormais de 20 secondes. Une annulation interne indépendante de l'arrêt du service entre dans la reprise ; les événements distinguent tentative, session authentifiée, coupure, échec, motif et temporisation. Le backoff avec jitter croît de 0,5–1 seconde jusqu'à 30–60 secondes, sans limite arbitraire du nombre de tentatives. Une nouvelle session WSS/mTLS est établie à chaque reprise, sans reprise TLS.

**Défaut natif du flux CRL existant.** La tâche de synchronisation exigeait exactement une carte active et retirait la copie HTTP de CRL en cas de refus. L'ajout de Wintun provoquait `NIC_NOT_EXPECTED`, puis `/crl/adcs-home.txt` répondait 401 et les reconnexions mTLS étaient refusées. `Sync-Speed8SignedCrl.ps1` reconnaît maintenant la carte Hyper-V attendue et les seules cartes Kermaria Speed8 du lot, avec identité, adresse et absence de route par défaut contrôlées. Les vérifications cryptographiques, la fraîcheur et le retrait en cas d'échec sont conservés. Ce correctif est installé comme action de la tâche de synchronisation existante sur les deux VM. Aucune nouvelle CA, émission de certificat ou désactivation de CRL.

Essais :

| Essai | Observation |
|---|---|
| Contrôleur arrêté, défaut CRL reproduit | Tentatives successives, dont une attente bornée à 20 s ; retour online à la tentative 14 après réparation du flux CRL ; PID client 7428 conservé |
| Coupure TCP 5089 de 45 s | PID client 6004 conservé ; règle retirée à `17:32:30.717Z`, nouvelle session authentifiée à `17:32:32.525Z`, soit environ 1,8 s après retrait |
| Redémarrage du contrôleur, build qualifié | API PID 7800 → 5428 ; client PID **4340 → 4340** ; contrôleur démarré à `17:59:24.349Z`, nouvelle observation reçue à `17:59:30.896Z`, online confirmé par le script |

Le dernier essai exécute réellement `Test-Speed8WssReconnect.ps1`. Les fichiers `wss-qualified-*.json` conservent les dates et événements. Ces observations démontrent les reprises de cette campagne ; elles n'attribuent pas l'incident historique initial à une cause unique sans ses journaux.

## Benchmarks VPN

Créneau autorisé après confirmation de fin de campagne Claude. iperf3 **3.22**, même binaire et DLL Cygwin dans les deux VM, trois passages par cas, un flux TCP, **8 secondes mesurées + 1 seconde d'échauffement**, adresses explicitement liées au tunnel. UDP : débit offert **100 Mb/s**, datagrammes de **1200 octets**. Les chiffres sont ceux du récepteur.

| VPN / sens | TCP médian, Mb/s | Min–max TCP | UDP reçu médian, Mb/s | Pertes UDP max | Jitter UDP médian |
|---|---:|---:|---:|---:|---:|
| Kermaria client → contrôleur | **828,57** | 776,79–889,53 | 99,99 | 0 % | 0,0032 ms |
| Kermaria contrôleur → client | **499,97** | 490,33–509,56 | 99,99 | 0,0780 % | 0,0496 ms |
| WireGuard client → contrôleur | **2610,32** | 2509,04–2688,38 | 99,82 | 0,2013 % | 0,0333 ms |
| WireGuard contrôleur → client | **2555,65** | 2492,97–2579,19 | 99,86 | 0,1775 % | 0,0311 ms |

Le seuil initial de 100 Mb/s TCP dans les deux sens est dépassé. L'UDP à 100 Mb/s offert ne mesure pas une capacité maximale. Les petites pertes sont celles rapportées par iperf3, sans attribution à une cause réseau particulière.

Comparaison indicative sur les mêmes VM et le même transport privé : WireGuardNT utilise `/32` avec route hôte et MTU 1420 ; Kermaria `/30` et MTU 1500. La charge des autres VM du serveur physique n'a pas été gelée. Les mesures ne sont donc pas une certification d'équivalence de tous les paramètres. Les sessions WireGuard sont ensuite fermées proprement ; absence de processus, adresses et routes vérifiée dans `wireguard-cleanup-*.json`. Les clés privées sont restées en mémoire sur leur VM respective.

CPU global des VM pendant les mesures Kermaria, échantillonné et corrélé aux fenêtres iperf :

| Charge | Client, 8 vCPU : moyenne / pic | Contrôleur, 4 vCPU : moyenne / pic |
|---|---:|---:|
| TCP | 33,25 % / 59 % | 76,95 % / 93 % |
| UDP 100 Mb/s | 5,12 % / 32 % | 8,16 % / 51 % |

Ces pourcentages incluent l'OS, le VPN et iperf3 dans chaque VM. Les CPU des processus iperf3 sont conservés séparément pour les deux protocoles VPN ; ils ne représentent pas le coût total du pilote WireGuard. Les moyennes globales WireGuard n'ont pas été échantillonnées. Les JSON bruts et `measurements.json` permettent de contrôler chaque valeur. La première série Kermaria, avant déploiement du MTU automatique, reste dans `kermaria-initial` et n'est pas la série de référence ci-dessus.

Source du binaire Windows iperf3 : [publication du projet de portage Windows 3.22](https://github.com/ar51an/iperf3-win-builds/releases/tag/3.22), archive vérifiée contre son digest GitHub. Il s'agit du portage Windows, pas d'un binaire Windows signé par ESnet.

## Correctifs, tests et commits

- `6d27102b` — délai de poignée de main, superviseur de reprise et tests isolés.
- `0dde67de` — profil LAB_ONLY signé, activation explicite du transport de benchmark, pair Windows KVP3, scripts de qualification, comparaison WireGuard et première gestion du MTU.
- `35542820` — lecture ciblée du MTU **IPv4** Windows, convergence bornée, restauration de l'état détenu, instrumentation native et ajustements du banc.
- `2b322a85` — runners de régression du superviseur et de la convergence MTU, plus fixture HTTP vérifiant la remise à disposition d'un fichier CRL sans ouvrir l'API anonyme.

Corrections révélées pendant l'intégration : prise en charge du BOM UTF-8 du fichier de gestion existant ; contrôle du SAN client exact dans le callback QUIC face au `RemoteCertificateNameMismatch` observé ; MTU Wintun initial à 65535 ; vérification initiale via `.GetIPv4Properties().Mtu` ne confirmant pas `NlMtu` IPv4. La lecture finale utilise `Get-NetIPInterface` sur l'index détenu et la famille IPv4. Aucun contrôle de chaîne ou de révocation n'est retiré.

Le contrôle de nom client utilise [`MatchesHostname`](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.matcheshostname?view=net-10.0), sans joker ni repli sur le CN. La [source du runtime QUIC](https://source.dot.net/System.Net.Quic/System/Net/Quic/QuicConnection.SslConnectionOptions.cs.html) montre le passage du nom cible au contrôle des propriétés du certificat ; le callback vérifie ici le SAN de la machine cliente attendue indépendamment de cette comparaison.

Tests réussis : compilation Agent sans erreur/avertissement, suite Agent, tests de reprise WSS, autorisation signée RSA/ECDSA sur fixtures, BOM/JSON dupliqué, expirations et mauvais périmètres, transitions/rollback MTU sur doubles, véritable requête et parseur KVP3 liés aux tests du pair, cadrage, refus SAN/pin/chaîne, contrôles WireGuard et échange des seules clés publiques. Les tests de fixture sont distincts des essais natifs décrits plus haut.

**La suite générale `Kermaria.ManagedAdapters.Tests` n'est pas déclarée verte.** Sur le PC de build, elle échoue par intermittence sur le remplacement atomique du journal : `UnauthorizedAccessException`, `0x80070005`. L'échec est aussi reproduit avec le journal inchangé et les tests extraits de HEAD, à des opérations différentes ; une sonde a échoué au remplacement 113 sur 250. Un handle externe sans partage de suppression reproduit le même HRESULT, sans démontrer qu'il explique l'incident réel. Aucun correctif de retry n'a été ajouté sur cette hypothèse. Sources de la sonde conservées sous `.codex/qualification/journal-head-cdfe30d439be4c27b8f799629829c948`. Une trace des ouvertures/refus de remplacement est nécessaire avant correction. Cette réserve bloque une déclaration de qualification générale du journal ; elle n'efface pas les résultats natifs du tunnel.

## Commandes et reproduction

Depuis le worktree Codex ; les commandes distantes passent par le bridge local de laboratoire, avec contrôles du nom de VM, de son UUID et du vSwitch privé. Les identifiants DPAPI existants restent dans leur dossier exclu de Git. Aucun secret n'est donné en ligne de commande ou dans ce rapport.

```powershell
git status --short --branch
git worktree list
dotnet run --project shared/Kermaria.ManagedAdapters.ReconnectTests -c Release
dotnet run --project lab/speed8-client-authorization-tests -c Release
dotnet run --project lab/speed8-client-authorization-tests -c Release -- --test-mtu-convergence
dotnet run --project lab/speed8-quic-peer -c Release -- --self-test
dotnet run --project lab/speed8-wireguard-compare -c Release -- --self-test
dotnet run --project windows/client/Kermaria.Agent.Tests -c Release
dotnet run --project server/control-api/Kermaria.ControlApi.CrlStaticTests -c Release
dotnet publish windows/client/Kermaria.ServiceHost -c Release -r win-x64 --self-contained true -o <sortie-projet>
dotnet publish lab/speed8-quic-peer -c Release -r win-x64 --self-contained true -o <sortie-projet>
```

Le provisionnement réellement exécuté est encapsulé dans `New-Speed8Documents.ps1`, `Sign-Speed8Configuration.ps1`, `Copy-Speed8Payload.ps1`, `Deploy-Speed8Client.ps1` et `Invoke-Speed8ManagedOperation.ps1` (`Publish`, `Apply`, `Connect`, `Disconnect`, `Inspect`). Ne pas rejouer le script d'enrôlement initial sur une machine déjà provisionnée. Les demandes d'opération ont une identité et une échéance, et sont journalisées sur le contrôleur et le client.

```powershell
# Scénario WSS reproductible, avec vérification du PID client et du retour online.
./lab/speed8-qualification/Test-Speed8WssReconnect.ps1 `
  -Fault ControllerRestart `
  -EvidenceDirectory .codex/qualification/speed8-tunnel-20261112/reconnexion-nouvel-essai

# Commandes iperf réellement utilisées dans les VM ; ajouter -R pour le retour.
iperf3.exe -s -B 10.254.88.1 -p 18889 -J --logfile <journal-projet>
iperf3.exe -c 10.254.88.1 -B 10.254.88.2 -p 18889 -t 8 -O 1 -J --get-server-output
iperf3.exe -c 10.254.88.1 -B 10.254.88.2 -p 18889 -t 8 -O 1 -J --get-server-output -u -b 100M -l 1200

python lab/speed8-qualification/inspect_quic_capture.py `
  lab/evidence/speed8-tunnel-20261112/quic-qualified.pcapng
python lab/speed8-qualification/summarize_speed8.py lab/evidence/speed8-tunnel-20261112
python lab/speed8-qualification/verify_final_evidence.py lab/evidence/speed8-tunnel-20261112
```

## État conservé et renouvellement

Le client utilise `KermariaVpnTunnel` et le service de politique sous SYSTEM, dans `C:\LAB_ONLY\speed8-tunnel-20261112\client-qualified-35542820`. Le pair est lancé par la tâche `KVP-Speed8-Peer-20261112`, depuis `peer-qualified-35542820`. Le profil d'accès et l'autorisation sont dans `C:\ProgramData\KermariaVpnL3Active`, avec ACL administrateurs/SYSTEM. La politique du pair est dans `config-v2`. La tâche CRL existante référence `Sync-Speed8SignedCrl.ps1` dans la racine du lot : ce fichier est une dépendance active à conserver.

Le tunnel est laissé connecté dans la limite de son autorisation signée. Il ne s'agit pas d'un bail permanent ni d'une preuve de reconnexion automatique du **tunnel de données** après expiration ; les essais de reconnexion de cette mission portent sur WSS. Le mode Always On L3 n'a pas été activé pour cette campagne.

Pour l'échange de clés publiques WireGuard sous SYSTEM, les ACL du répertoire `C:\LAB_ONLY` du contrôleur et de la racine du lot ont été restreintes à administrateurs/SYSTEM. Le répertoire initial autorisait la création de fichiers/dossiers par les utilisateurs ; le comparateur le refusait. La SDDL initiale du parent est sauvegardée dans `controller-lab-root-acl-before.txt`, sous la racine protégée du lot. Aucun contenu de fichier des anciens lots n'a été remplacé par cette opération.

Certificats AD CS existants : client **18 novembre 2026 à 18:43:28 Paris**, contrôleur **18 novembre à 18:43:41 Paris**. Préparer le renouvellement **au plus tard le 16 novembre**, avec la CA et les modèles existants : vérifier publication du modèle et droits, générer/accepter la demande sur la VM propriétaire avec clé non exportable, contrôler SAN/usages/CRL, puis mettre à jour de façon coordonnée les pins d'enrôlement, du canal, du pair LAB et les autorisations signées. Les pins du pair LAB sont explicitement liés aux certificats de cette campagne et devront être actualisés. Une rotation sans interruption de tous ces consommateurs n'est pas qualifiée. Aucune nouvelle émission PKI, modification de CA/GPO ni automatisation de renouvellement n'a été exécutée ici.

Les tâches de test iperf et écho n'ont pas de déclencheur automatique. Leurs processus sont arrêtés, ainsi que les sessions WireGuard. Les sources, preuves, derniers binaires qualifiés et dépendances de reproduction sont conservés. **Le contrôle automatique a refusé la suppression des publications temporaires locales avant toute exécution**, avec le motif `blocked by policy`. Aucun espace libéré n'est revendiqué ; `cleanup.json` consigne ce refus et les dépendances conservées. Les sorties `bin/obj` visées par un refus antérieur ne sont pas supprimées ni déplacées pour contourner ce refus. Les suppressions de publications sur VM n'ont pas été tentées ensuite. Aucun MSI/artefact WDK de Claude n'a été remplacé ou supprimé.
