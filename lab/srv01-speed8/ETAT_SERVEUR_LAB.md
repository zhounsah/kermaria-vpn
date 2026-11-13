# LAB_ONLY — État du serveur Speed8

> Instantané initial de préparation, antérieur aux mesures. La campagne est désormais validée et les deux VM sont arrêtées ; voir [le résultat final et les preuves](../evidence/srv01-speed8-20261110/README.md).

État observé le 10 novembre 2026 vers 19 h 05, heure de Paris.

- Hyper-V : VM serveur `f4a2b1ce-d6e3-46c1-9318-7079afdd1765`, démarrée, switch privé `KVP-SPEED8`.
- Identité SMBIOS Linux : `ee094c5c-0dd3-49cc-b040-d5a3a8811dea`. Les deux UUID ne sont pas interchangeables.
- Installation locale Ubuntu : `APT_EXIT=0` ; `charon-systemd`, `strongswan-swanctl`, `xl2tpd`, `wireguard-tools` et `iperf3` sont installés.
- Console : strongSwan, xl2tpd et wg-quick sont actifs ; profils IKEv1/L2TP et IKEv2 chargés ; UDP 500, 4500, 1701 et 51820 en écoute. Le service CRL écoute sur `198.18.90.1:8080`.
- Banc du parent actif sur TCP 5201 aux adresses `198.18.90.1`, `10.254.84.1`, `10.254.85.1`, `10.254.86.1`. Il a été renouvelé pour 30 minutes ; échéance approximative vers 19 h 35, à vérifier avant les mesures.
- Résultats invités : `/root/kvp-speed8/server-results.json` ; ressources et tableau `speedtests` vide observés. La collecte vers `/root/kvp-speed8/protocol-traces.log` contient des échantillons vérifiés. Le service de lecture, limité à ces deux fichiers et aux adresses privées serveur/client, est prévu pour 45 minutes, approximativement jusqu'à 19 h 50.
- Depuis la VM cliente `198.18.90.2`, récupérer après les essais `http://198.18.90.1:8082/server-results.json` et `http://198.18.90.1:8082/protocol-traces.log`. La lecture HTTP locale dans l'invité serveur est vérifiée ; l'accès depuis la VM cliente ne l'est pas encore. Les fichiers récupérés peuvent contenir des identifiants publics et métadonnées du labo : les conserver dans un répertoire privé.
- Aide facultative à intégrer par le responsable client : `lab/srv01-speed8/fetch-speed8-evidence.ps1`. Depuis Windows client, invoquer avec `-ConfirmLab LAB_ONLY -Destination <nouveau_repertoire_prive>`. Le script vérifie l'adresse client et le JSON, protège la destination et calcule les empreintes ; il n'a pas été exécuté sur le client.
- Collecteur hôte préparé sur SRV-01 : `F:\KermariaVPN\LAB-Speed8-20261110\SERVER\benchmark-transfer\Collect-Speed8Evidence-SRV01.ps1`. Il exige `-ConfirmLab LAB_ONLY -ClientCredential <PSCredential>`, lit les deux fichiers en mémoire par PowerShell Direct depuis la VM cliente et les écrit sous `SERVER\private\evidence-<horodatage>` avec contrôle SHA-256. La session PowerShell Direct et le transfert ne sont pas encore testés. Aucun mot de passe ni clé ne doit être passé en clair dans la commande ou dans les journaux.
- SSH : service actif ; root et mots de passe désactivés ; connexion authentifiée par clé non encore prouvée.
- Nouvelle PKI et payload client : `C:\Users\zhounsah\AppData\Local\KermariaVPN\LAB-Speed8-20261110\SERVER-private-pki-01\client-payload`. Le fichier `lab-config.incomplete.json` contient les paramètres publics, mais `machineId` reste à renseigner avec le SMBIOS réel du client. Intégrer les nouveaux fichiers avant de signer le manifeste ; le script parent existant reprend l'ancien runtime.
- Certificats serveur et client : signatures vérifiées, expiration le 11 novembre 2026 à 17:37:08 UTC. Certificat, CRL et paires WireGuard vérifiés localement.
- Matériel serveur et ISO avec secrets sur SRV-01 : sous `F:\KermariaVPN\LAB-Speed8-20261110\SERVER\private`, à ACL restrictives.
- Preuves console SRV-01 : `SERVER\console-install-02.png`, `SERVER\console-services-03.png` et `SERVER\console-evidence-02.png`.

**Limite :** aucune négociation IPsec, poignée de main WireGuard, session PPP ni mesure client n'est encore prouvée. Les écoutes et les échantillons initiaux ne constituent pas une preuve de trafic VPN.
