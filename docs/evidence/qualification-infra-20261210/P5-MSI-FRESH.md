# Prévol P5 sur le serveur MSI 1.0.62

Le coordinateur a affecté à cette recette `KVP-SSL-MSI-FRESH` (`a2e92f39-ca7e-4212-8c24-db74665e9eb8`), Windows Server 2025 hors domaine. Le point 1.0.62 vierge (`5c1d706d-22b9-4afe-bbed-2078ea43319b`) a été utilisé après sauvegarde à froid du point 1.0.54 pré-P5 (`28b23b98-7130-4d2a-abd2-dcda86b57313`). Tous les checkpoints précédents sont conservés. [Prévol Hyper‑V](p5-msi-fresh-hyperv-preflight.json) · [Checkpoints](p5-msi-fresh-qualified-checkpoint.json)

La chaîne `Online / ExcludeRoot / NoFlag` et Authenticode ont repassé sous LocalSystem pour l’installateur serveur 1.0.62 exact, SHA‑256 `908294ED0C01C222E98254476BCA1A27791B308A47466FAFB627BBA75C0CCFBC`, et le binaire de gestion installé. Secure Boot et TPM sont actifs. HVCI est inactif. La gestion tourne en boucle locale et `/api/v1/product` a retourné un état neutre, sans moteur, administrateur ni objet réseau créé et avec admission fermée. [Reçu Windows et LocalSystem](p5-msi-fresh-neutral-trust.json)

| Carte | ActiveStore observé | Commutateur Hyper‑V |
| --- | --- | --- |
| `KvpP5Wan` | `10.245.230.3/24`, `Preferred` | `KVP-IPSEC-DEV-WAN` (`40a8f8cb-0b51-4fd6-8704-9238f0439be7`) |
| `KvpP5Lan` | `10.245.233.1/24`, `Preferred` | `KVP-IPSEC-DEV-LAN-A` (`7189118e-5957-4b5a-bdf3-ff93fa967264`) |

Les deux commutateurs sont privés. Les autres membres étaient arrêtés au raccordement, y compris DEV2. Après attache, DHCP a été constaté désactivé sur les deux cartes, sans DNS configuré ni route par défaut. Le stockage persistant avait temporairement divergé de l’état DHCP courant lorsque les cartes étaient déconnectées. Le verdict réseau s’appuie sur l’ActiveStore observé avec les deux liens établis. La vue IPv4 .NET et ActiveStore ont toutes deux montré le transfert désactivé. [Attache Hyper‑V](p5-msi-fresh-attached-private.json) · [Routes et adresses effectives](p5-msi-fresh-network-activestore.json) · [Relevé de transfert .NET](p5-forwarding-readonly.json)

Le pair et les deux clients Linux ont démarré sur leurs liens privés avec un battement normal. Le LAB utilisait **6 Gio**. Hyper‑V ne rapportait aucune IPv4 Linux. Une lecture des routes et de strongSwan via un accès Linux déjà habilité restait nécessaire. Turing a rendu la fenêtre avant ouverture de session Windows, configuration de l’assistant ou trafic. Le MSI exact `4ddddd28` précède la garde de transit `WindowsSiteTransitGuard` de `b7ef4f24`. La décision de coordination maintient le transfert IPv4 fermé sur ce candidat. **Prévol installation et liaisons validé. Recette de trafic P5 non exécutée.** [État Linux et mémoire](p5-linux-private-guests.json) · [Résumé P5](../campagne-20261210/RECONCILIATION.md:39)

Les trois Linux sont revenus à `Off`. MSI-FRESH a été arrêté, le point de preuve P5 `56aaf52c-2c00-4e15-b1e7-501441e4e373` conservé, puis le point pré-P5 1.0.54 restauré à froid. Une première lecture Hyper‑V après bascule a indiqué un objet introuvable. La relecture a confirmé la VM `Off`, zéro carte, tous les checkpoints conservés et le parent du disque actif identique au disque du point de retour. DEV2 est resté arrêté. [Arrêt Linux](p5-linux-restored-off.json) · [Restitution Hyper‑V](p5-msi-fresh-restored-off.json) · [Chaîne VHDX du retour](p5-msi-fresh-restoration-vhd-chain.json)

## Banc initial du 2 décembre, relecture du 11 décembre

À 01 h 30 min 23 s Paris, une lecture Hyper‑V de SRV-01 confirme trois commutateurs `Private` et quatre invités à l’arrêt. Le WAN relie les VM historiques Windows et Linux. Le LAN-A relie Windows au client A et le LAN-B relie Linux au client B. Les deux LAN ont des GUID distincts. L’enveloppe active était de 16 Gio et les quatre VM ajouteraient 8 Gio. Les reçus du 2 décembre attestent le SSH épinglé à partir de la VM Windows historique. Cette VM reste conservée comme preuve d’incident en 1.0.58. L’accès courant au pair depuis une autre VM et la recette de trafic de la 1.0.65 restent à établir. [Topologie et historique de qualification](../site-to-site-20261202/SUIVI.md).

## Deuxième passerelle Windows 1.0.66

Le 11 décembre 2026 à 06 h 15 Paris, Speed8-CLIENT (`d65dce9c-1f70-4285-b57d-f2cbeb847b72`), Windows Server 2025, conserve son unique raccordement sur le Private Speed8. La passerelle historique reste arrêtée. Le serveur 1.0.66 exact, SHA-256 `6056D82064025BC6DA92B4B88B85FAA44A8EF4AD5EAEB75D266C702E0F999A46`, a passé WinVerifyTrust primaire avec révocation en ligne hors racine dans B. Windows Installer a rendu 0. Le binaire de gestion installé a également passé le contrôle primaire au SHA-256 attendu.

La gestion LocalSystem répond `200` à `/api/v1/product` sur `127.0.0.1:49677`, en mode `unconfigured`, et la lecture anonyme de la configuration renvoie `401`. Le moteur et le frontal sont absents. Les clients 0.8.4 et 1.0.20, leurs dix services et binaires contrôlés, le TAP, les autres pilotes réseau et les adresses historiques concordent avant et après.

Speed8-CLIENT est `Off` au point `e20557ef-45c2-4e0b-8697-b2780a326d4e`, parent disque vérifié. Les trois checkpoints antérieurs sont conservés. Le LAB est à 6 Gio alloués pour 12 Gio d’enveloppe active. Deux passerelles de 4 Gio porteraient l’enveloppe à 20 Gio. Quatre invités Windows de 4 Gio exigent 8 Gio d’activité hors lot au maximum. Ce résultat valide la préparation de la deuxième passerelle. L’activation IKE et le trafic inter-LAN Windows–Windows restent à exercer. [Reçu du serveur Speed8 1.0.66](p5-speed8-server1066-native.json)

## Préparation de P0-PEER comme passerelle B

Le 11 décembre 2026 à 06 h 32 Paris, le point froid pré-P5 `0cdf9cbd-0b41-4df5-a1f2-d1e482cdd105` est créé sur `KVP-SSL-P0-PEER` et son parent disque est vérifié. L’invité confirme Windows Server 2025, Secure Boot et vTPM. Les deux NIC privées portent `198.51.100.2/24` et `10.193.72.2/24`. DHCP et DNS sont actifs avec les deux portées attendues. Aucune route par défaut et aucun écouteur UDP 500/4500 ne sont relevés.

Le MSI exact 1.0.66 vérifie son SHA-256, puis `WinVerifyTrust` sur la signature primaire avec révocation en ligne hors racine renvoie `0x800B010A` (`CERT_E_CHAINING`). Windows ne construit pas la chaîne jusqu’à une racine de confiance dans cet invité. Le contrôle n’identifie pas le certificat intermédiaire ou racine en cause. L’arrêt intervient avant Windows Installer, sans service de gestion 1.0.66 ni point préparé.

À 06 h 33 min 51 s, P0-PEER est `Off`, avec les deux cartes privées d’origine et les deux checkpoints conservés. L’essai a utilisé 16 Gio d’enveloppe LAB maximale. [Reçu du point froid et de la chaîne refusée](p5-p0-peer-server1066-trust-blocked.json)

À 06 h 42 Paris, la procédure LAB de confiance autorisée a constaté l’absence de la racine publique `home-KERMARIA-SRV-03-CA` et importé son DER approuvé `FEB7EFCD…4319` dans le seul magasin racine de l’invité. La paire CRL base/delta publique a été vérifiée avant dépôt. Les échéances relues sont le 14 février 2027 et le 14 décembre 2026 à 21 h 19 Paris, respectivement. Sous LocalSystem, le MSI exact passe Authenticode, la chaîne `Online / ExcludeRoot / NoFlag` et WinVerifyTrust primaire `0x00000000`. La tâche de contrôle est retirée.

Windows Installer a ensuite rendu 0. Le binaire de gestion exact passe WinVerifyTrust et l’API LocalSystem répond `200` à `/api/v1/product` sur `127.0.0.1:49676` en mode `unconfigured`. La lecture anonyme de la configuration renvoie `401`. Le moteur et le frontal restent absents. Les PID DHCP/DNS, les portées et zones, les deux adresses et la disponibilité d’UDP 500/4500 concordent avant et après. Le SMBIOS est `B3E37DA8-A65F-4CB4-96FB-A0A197C1387A`.

À 06 h 46 min 24 s, P0-PEER est `Off` au point préparé `620f1138-00bd-4da0-b3b4-a41101e71f45`, parent disque vérifié. Le point pré-P5 et le checkpoint original sont conservés. Les deux NIC privées d’origine concordent. L’essai a respecté une enveloppe maximale de 16 Gio. [Reçu de confiance et d’installation](p5-p0-peer-server1066-native.json)

## Mise à niveau des deux passerelles vers 1.0.67

Le 11 décembre 2026, Windows Installer (`/i /qn /norestart`) a rendu 0 sur MSI-FRESH et sur P0-PEER depuis leurs points froids 1.0.66. Le MSI exact `BCE1DCE39D7B626E628CF096581FAABCD9E17D63C1D3062F922A891312124202` et le binaire de gestion installé ont passé WinVerifyTrust et la vérification en ligne de la chaîne hors racine sous LocalSystem. La gestion locale répond HTTP 200 en mode neutre et 401 pour la lecture de configuration anonyme. Secure Boot et vTPM restent actifs sur A et B. HVCI reste actif sur A et inactif sur B, comme au départ. [Reçus natifs et SHA-256 des journaux MSI](p5-server1067-pair-native.json)

| Nœud | Checkpoint 1.0.67 | État observé à Paris | Réseau Hyper-V |
| --- | --- | --- | --- |
| A · MSI-FRESH | `d0fdce4c-3f76-4957-a56a-69e9eee1a5ab` | `Off` à 07 h 16 min 02 s | Aucune carte |
| B · P0-PEER | `0cc8630b-7a6d-424a-9a60-64537007e548` | `Off` à 07 h 22 min 48 s | Deux cartes privées d’origine |

Les filiations des disques et la présence de tous les checkpoints antérieurs ont été relues. Sur B, les états et PID DHCP/DNS, les portées, les liaisons DHCP, les zones et les adresses concordent avant et après la mise à niveau. L’enveloppe maximale du LAB était de 16 Gio pendant l’exécution séquentielle. La négociation IKE et le trafic P5 restent à exercer dans leur fenêtre dédiée.

À 07 h 31 Paris, après suspension de P5, le duo est revenu `Off` aux mêmes points 1.0.67. La tâche d’amorçage ponctuelle avait terminé sur les deux invités et avait été retirée. Les moteurs de fixture avaient démarré. Avant l’arrêt normal, aucun démon IKE ni écouteur UDP 500/4500 n’était observé et DHCP/DNS étaient encore actifs sur B. Les LAN P5 sont restés fermés. Une lecture Hyper-V indépendante a vérifié les deux parents disque, les points conservés, A sans carte et B sur ses deux liens privés d’origine. Le LAB est revenu à 6 Gio alloués pour un maximum configuré de 12 Gio.
