# Kermaria VPN — transport principal SSL/TLS

Décision utilisateur du 14 novembre 2026. Transport principal : **TLS 1.3 sur TCP 443, mTLS X.509**, transportant les trames du moteur VPN existant. Développement QUIC/UDP suspendu jusqu'à nouvel ordre ; implémentations, politiques et preuves historiques conservées. Aucun résultat QUIC n'est une preuve de recette SSL/TLS. **Phases 11/12 ouvertes, production non autorisée.**

## Implémentation de ce lot

- `windows/client/Kermaria.Agent/L3ActiveSession.cs` sélectionne directement TLS. Les `TlsEndpoints` explicites conservent leur ordre et leur port ; sans liste, le défaut est `TransportRemoteIp:443`. Seule une erreur de connectivité TCP antérieure à l'authentification autorise l'essai d'un autre endpoint TLS. Aucune erreur TLS, mTLS, ALPN, CRL, d'admission ou de politique ne permet un repli QUIC.
- `TlsTransportActive` conserve TLS 1.3, `kermaria/3`, admission KVP3, identité Windows, validation de nom, chaîne et révocation. Les états connectés et compteurs restent issus du moteur réel. L'interface `IActiveTransport` est réutilisée.
- `kvp-server-active` démarre désormais par défaut avec des listeners **TCP/TLS seulement**. Une adresse IP sans port signifie 443 ; un port explicite reste respecté. Sans `KVPN_ACTIVE_LISTENERS_FILE`, le fichier initial est créé à côté du journal `KVPN_ACTIVE_POLICY_STATE`, avec l'extension `tls-listeners.json`. Un fichier existant n'est jamais remplacé : sa configuration et sa révision restent autoritaires. La création est exclusive et les validations ordinaires des listeners restent obligatoires. Un fichier illisible ou invalide fait échouer le démarrage.
- Le lancement historique QUIC du binaire actif reste disponible exclusivement par `KVPN_ACTIVE_LEGACY_QUIC=ACTIVE`, incompatible avec `KVPN_ACTIVE_LISTENERS_FILE`. C'est un chemin de conservation, pas une campagne d'amélioration QUIC. Les anciennes API Rust et recettes LAB QUIC restent conservées.
- `KVPN_LAB_LISTENERS_FILE` permet la recette TLS du serveur LAB. `KVPN_LAB_WINDOWS_ALPN=LAB_ONLY` fonctionne désormais aussi en TLS/TCP : ALPN `kermaria/3`, KVP3 et CRL obligatoire, avec les seules adresses loopback ou réseau d'essai 198.18/15. Ce choix de protocole ne transforme pas une politique LAB en politique de production.
- Les sessions TLS passent par le même fabric, les mêmes hubs, ACL, réservations de ports et routeur IPv4. Le nom historique de la crate `kvp-transport-quic` est conservé pour éviter une migration sans rapport avec le transport.
- La console propose TCP/TLS 443 pour un nouveau listener, initialement désactivé. L'administrateur doit fournir l'adresse et l'identité nécessaires ; une configuration existante n'est pas migrée silencieusement.

Le démarrage historique de `kvp-server-lab` sans fichier de listeners reste une recette QUIC. Pour la nouvelle recette Windows TLS L3, fournir explicitement le fichier TLS et les options CRL/ALPN ci-dessus. Le chemin L2 LAB historique utilise l'ALPN `kermaria-lab/3` : conserver `lab_active_alpn=false` pour ce client. Les deux variantes doivent être qualifiées séparément. L'exemple `lab/ssl-tls/listeners-tcp443-example.json` est un modèle non appliqué.

## Identité, AD CS et révocation

L'AD CS existante sur SRV-22 reste l'autorité privilégiée. Ce lot ne crée ni autorité de substitution pour le produit, ni nouvelle cryptographie. La PKI générée en mémoire par les tests est exclusivement une fixture locale. Aucun accès ou changement à SRV-22, aucun enrôlement réel et aucune signature de politique n'ont été réalisés dans ce lot.

Réutiliser les identités Windows existantes avec clés non exportables, chaîne approuvée, EKU client/serveur et SAN exacts. Le serveur LAB sait utiliser `cng:SHA256`. Le contrôle Windows CryptoAPI existant reste nécessaire pour la PKI d'entreprise et ses CRL base/delta ; une CRL WebPKI seule ne qualifie pas tout le cycle AD CS. Relever les échéances effectives et les numéros/fraîcheur des CRL au moment de la recette. Refuser une confiance incertaine ; ne jamais réinitialiser le journal anti-rejeu, signer à la place d'une autorité refusée ou désactiver la révocation.

La reconnexion emploie une **nouvelle authentification complète**. Le serveur TLS désactive les tickets, le stockage des sessions TLS et les données précoces. « Reprise de session » doit désigner la remise en service du VPN après une coupure avec une nouvelle décision de sécurité ; une reprise cryptographique TLS n'est pas revendiquée.

## Matrice de sortie réorientée

| Périmètre | Preuve requise avant clôture native |
| --- | --- |
| 11.1 Web/API/service | Même identité, commande, révision signée et accusé d'application réel jusqu'au moteur TLS ; rôles et refus vérifiés |
| 11.2 L2/L3 | Ethernet et IPv4 dans les deux sens sur interfaces Windows identifiées ; hubs/ACL et isolement effectifs ; routes et DNS split appliqués puis retirés exactement |
| 12.1 transport principal | Capture **TCP 443**, TLS 1.3 négocié, mTLS, ALPN, admission puis ICMP, TCP avec contenu vérifié et UDP applicatif à travers le tunnel |
| 12.2 Always On/reprise | Démarrage avant session utilisateur ; coupure/rétablissement sans état Connected fictif ; nouvelle authentification ; expiration, révocation et indisponibilité CRL ; nettoyage OS confirmé |
| 12.3 HA | Deux nœuds et témoin indépendants en LAB ; quorum, fencing, unicité de propriétaire, transfert réseau pendant bascule TLS et réauthentification |
| 12.4 passerelles | Garder les contrats IPsec existants ; OpenVPN et SSTP restent des passerelles distinctes avec négociation, identité et trafic prouvés pour chaque client annoncé |
| WSS/proxys | Voir `QUALIFICATION_WSS_PROXY_20261114.md` : le WSS de gestion n'est pas une preuve de transport VPN WSS |
| Performance | iperf3 bidirectionnel dans les vraies interfaces du tunnel, RTT, pertes, CPU et comportement sous pertes imposées ; référence directe séparée |
| Non-régression | Suites Rust, agent, Web et contrats concernés ; preuves locales séparées de la recette native |

L'architecture HA prévue pour SRV-24/25 est conservée. Ces noms expriment la cible d'architecture, sans autoriser d'intervention sur ces serveurs. Aucun hôte, service SoftEther, GPO, VLAN ou poste réel n'est à modifier par la recette LAB.

## État et preuves

Le bilan daté et les résultats exécutés de ce lot sont dans `RESULTATS_SSL_TLS_20261114.md` et `docs/evidence/ssl-tls-20261114/`. Les tests de sockets réelles valident le transport local avec des trames synthétiques ; ils ne prouvent ni NDIS/Wintun natif, ni débit VPN, ni HA opérationnelle. Le prévol ne doit jamais produire un PASS E2E sur la seule présence d'un certificat, d'un listener ou d'un service Running.
