# Préparation de qualification SSL/TLS, WSS et proxy — 14 novembre 2026

## État vérifiable dans les sources

Le transport VPN `tls_tcp` est une connexion TCP directe portant TLS ; côté Windows, `L3ActiveSession.RunAsync` appelle `TlsTransportActive.ConnectAsync`, qui ouvre une socket vers l'adresse distante puis configure `SslStream`, TLS 1.3, ALPN et certificat client (`windows/client/Kermaria.Agent/ActiveTransport.cs`). Le chemin Rust ouvre également la socket TCP directement puis le connecteur TLS (`tls_tcp::connect`, `crates/kvp-transport-quic/src/tls_tcp.rs`). Ces chemins inspectés ne mettent pas en œuvre un tunnel HTTP CONNECT ni WSS pour les données VPN. Cela ne préjuge pas d'autres composants externes ou d'un futur changement du code.

Le WSS existant est un **canal de gestion** d'adaptateurs : chemin `/machine/v1/managed-adapters/channel` et messages de gestion dans `shared/Kermaria.ManagedAdapters/ManagementChannel.cs:18-42` ; le client impose `wss`, utilise `ClientWebSocket`, TLS 1.3 et un certificat client, mais configure `UseProxy = false` (`shared/Kermaria.ManagedAdapters/ManagedChannelClient.cs:15-55`). Son existence ne prouve ni données VPN sur WSS ni traversée d'un proxy. L'API de listeners accepte `tls_tcp` et `quic_udp`, pas un type WSS (`server/control-api/Kermaria.ControlApi/ListenerEndpoints.cs:38`). Le présent lot n'ajoute aucune de ces capacités.

## Précontrôle invité, sans application

`lab/ssl-tls/Get-GuestPreflight.ps1` est destiné à être lancé **localement dans chaque invité Client et Controller isolé**, après identification et autorisation de la cible. Exemple, depuis le répertoire contenant le script :

```powershell
.\Get-GuestPreflight.ps1
```

La sortie JSON standard relève l'UUID et les propriétés de la machine, les métadonnées publiques des certificats `CN=KVP-*lab.home.bzh` du magasin `LocalMachine\My` (SHA-256 DER, dates, OID EKU), les sockets TCP 443 ou associées aux processus Kermaria connus, et les sockets UDP locales correspondantes. Une autorisation de lecture insuffisante est signalée comme indisponible ou partielle. Aucun argument de processus, clé ou contenu de certificat n'est exporté. Le script ne contacte aucun serveur et ne modifie ni fichier, ni magasin, ni état réseau ; il n'écrit pas lui-même de fichier. L'opérateur peut conserver sa sortie conformément aux règles de preuve du laboratoire.

La dernière observation historique de synchronisation CRL est lue si présente, avec son âge, depuis le chemin utilisé par `lab/speed8-qualification/Sync-Speed8SignedCrl.ps1:11-12,129-139`. **La fraîcheur actuelle reste `unknown`** : aucun téléchargement, contrôle de signature, `NextUpdate` ou vérification de révocation en direct n'est effectué. Les journaux connus sont limités aux 200 dernières lignes et seules les valeurs JSON de premier niveau `transport` égales à `tls_tcp` ou `quic_udp` sont rapportées, sans contenu brut. Une liste vide n'établit ni absence de session ni transport effectif. Le chemin du journal moteur dépend du dossier historique de déploiement (`lab/rc1-rust-speed8/Publish-Speed8Engine.ps1:16` et `lab/rc1-rust-speed8/Run-Speed8Rust.ps1:26`) ; le journal pair est celui de `lab/speed8-qualification/Run-Speed8Peer.ps1:3-4`.

Comparer manuellement l'UUID et le rôle à l'inventaire autorisé ; le script ne certifie pas l'identité ou l'isolation. L'ancien banc associait Controller à `198.18.10.1` et Client à `198.18.10.2` (`lab/speed8-qualification/Sync-Speed8SignedCrl.ps1:5-8,24`). L'exemple [listeners-tcp443-example.json](../lab/ssl-tls/listeners-tcp443-example.json) est **un exemple uniquement**, non appliqué : il écoute sur `198.18.10.2:443` si cette adresse est effectivement attribuée à l'hôte choisi. Il ne convient pas automatiquement au Controller historique. Revoir adresse, certificat, droits, révision et configuration existante avant toute utilisation ; un remplacement intégral peut supprimer d'autres listeners. Le précontrôle ne prouve ni mTLS, ni trafic, ni résultat E2E.

## Essais réels à réaliser séparément

Après implémentation et autorisation explicites, sur un réseau isolé avec Client, Controller et proxy identifiés :

1. Établir une référence directe TCP 443 : listener observé, identité serveur et client, négociation TLS 1.3/ALPN, contrôle CRL valide, admission et trafic bidirectionnel réel dans le tunnel (ICMP puis TCP et UDP avec intégrité), corrélés aux journaux et aux captures. Tester certificat invalide, révoqué et CRL périmée ou indisponible : refus fermé.
2. Pour HTTP CONNECT, observer la requête et la destination exacte sur un proxy réel ; tester autorisation et refus, `407`, authentification valide et invalide, reprise, délais et perte du proxy, sans fuite d'identifiants. Prouver que le TLS VPN 1.3 et le mTLS aboutissent au véritable serveur après CONNECT, puis répéter le trafic bidirectionnel et les contrôles négatifs. Une connexion TCP ou un `200` CONNECT ne suffit pas.
3. Pour WSS VPN, implémenter et qualifier explicitement le transport de données, ses limites de trame et la fermeture/reconnexion ; prouver le trajet via proxy et le trafic réel. Tester authentification proxy, rupture, échec de négociation WSS et refus sans repli non autorisé. Distinguer les traces du canal de gestion de celles du tunnel de données.
4. Activer l'inspection TLS sur le banc : un certificat substitué, y compris signé par une CA d'inspection approuvée par l'OS mais non autorisée par la politique de confiance VPN, doit être refusé sans contournement ; vérifier aussi identité serveur, mTLS, révocation et absence de trafic de données. Documenter toute exception de confiance expressément conçue et autorisée avant d'en tester les effets.

## Capacités distinctes

| Voie | État dans les sources | Qualification nécessaire |
| --- | --- | --- |
| VPN Kermaria TLS/TCP | Choix principal Windows et nouveau démarrage serveur candidat ; TCP 443 par défaut, ports et fichiers explicites conservés. | Preuve native E2E sur les binaires et invités retenus ; proxy et WSS séparément. |
| QUIC/UDP | Type de listener conservé ; améliorations suspendues. | Qualification propre si réactivée ; aucune déduction à partir de TLS/TCP. |
| OpenVPN | Préparation externe expérimentale ; `external_lab_only` et `provider_not_integrated` côté agent (`windows/client/Kermaria.Agent/ProtocolAvailability.cs:31`). Un banc Linux TUN/L3 indépendant est décrit dans `crates/kvp-openvpn/README.md:42-45`. | Intégration, admission, interopérabilité et trafic réels dans le produit à qualifier ; TLS/TCP Kermaria ne parle pas automatiquement OpenVPN. |
| SSTP | Composants de préparation Windows, activation publique désactivée et état `Unknown` selon `windows/client/Kermaria.Sstp/README.md:1-14` ; `provider_not_integrated` dans `windows/client/Kermaria.Agent/ProtocolAvailability.cs:30`. | Intégration et essai SSTP natif, authentification, politiques et trafic ; TLS/TCP Kermaria ne démontre pas SSTP. |

L'architecture HA n'est pas modifiée. L'ADR prévoit deux nœuds et un témoin, quorum et fencing ; il décrit un prototype simulé sans HA physique validée (`docs/ADR-010-HA-FENCING.md:3-13,21-29`). Requalifier séparément basculement, fencing, partitions, reprise et trafic VPN avec le transport et les versions effectivement retenus.
