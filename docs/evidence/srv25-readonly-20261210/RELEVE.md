# SRV‑25 — inventaire préalable à la recette

Le 10 décembre 2026 à 16 h 52 Paris, l’inventaire MCP confirme `KERMARIA-SRV-25.home.bzh`, Windows Server 2025, VM `192fd9c4-9c6f-491f-8fc9-43d152da922c` hébergée sur SRV‑02. La commande native a vérifié le nom invité et le domaine réel `home.bzh` avant toute lecture. Aucun service, port, interface, règle, DNS ni route n’a été modifié. [Reçu natif et sondes RDC‑07](NATIF.json)

## Paquet et processus

Le registre Windows Installer indique **Kermaria VPN Server 1.0.49**, produit `{6D1614AB-709F-490D-8A8A-102AB9516276}`. Les versions et SHA ci-dessous proviennent des chemins d’image des processus en cours d’exécution. Le SHA du moteur enfant concorde avec le manifeste de provenance du paquet, source `34315951c3c18de10de7a5b14059dfaa66dfa276`.

| Rôle | Version et PID | Écoutes observées |
| --- | --- | --- |
| Gestion principale `Kermaria.ControlApi.exe` | `1.0.49.0`, PID 2868 | TCP 9443 |
| Service hôte moteur `Kermaria.ServerProduction.Host.exe` | `1.0.49.0`, PID 10184 | Processus parent du moteur |
| Moteur enfant `kvp-server-production.exe` | PID 1096, SHA‑256 `700C16A181EBEF8A1775DBBFD909AFBB8283CE59A5683AF7DE09CF0774FB57C4` | `192.168.100.225:18443` et `:2026` TCP, `127.0.0.1:19443` TCP |
| Gestion site-à-site distincte | `1.0.30.0`, PID 3084 | `127.0.0.1:9444` TCP |
| Diffuseur CRL | PID 4892 | `192.168.100.225:18080` TCP |

`RemoteAccess` (RRAS) et `SstpSvc` sont en cours d’exécution. Windows attribue TCP 443, TCP 1723 et UDP 1701 à `System` (PID 4). La preuve de socket seule ne détaille pas les liaisons HTTP.sys. Aucune écoute UDP 500/4500 ni processus IKE Kermaria ou composant SoftEther n’a été observé sur ce serveur dans ce relevé. `IKEEXT` est arrêté et désactivé. `PolicyAgent` est en cours d’exécution.

## Accès de gestion et prochaine preuve

Depuis RDC‑07, [la console HTTPS existante](https://kermaria-srv-25.home.bzh:9443/) et `GET /api/v1/product` renvoient **200** avec la validation TLS habituelle. Les routes de configuration et d’état site-à-site renvoient **401** sans session. Les connexions TCP à 18443 et 2026 réussissent depuis `172.16.90.1`. Une connexion TCP ne démontre ni l’admission VPN ni le trafic.

Le parcours le plus court utilise une session de lecture de la console déjà habilitée pour identifier, par domaine, le profil, l’organisation et le hub, le suffixe LDAPS, le compte dédié, le droit appliqué par le moteur et le flux de recette borné. Aucun tuple complet n’a été attesté dans cette fenêtre. L’ancienne recette L2 documente un autre état. [Recette antérieure](../srv25-1028-wan-20261123/PREPARATION.md)

La source du paquet configure l’annuaire par organisation avec un hôte, un suffixe et une base de recherche, sans referrals LDAP. Une validation pour `home.bzh` ne couvre donc pas en elle-même `clients.home.bzh` ni `culturevap.home.bzh`. Employer les objets existants et les comptes de fixture confirmés, sans toucher aux services ni aux chemins réels.
