# Administration HTTPS depuis MGMT — 17 novembre 2026

Accès vérifié : **https://kermaria-srv-25.home.bzh:9443** depuis le VLAN 90 MGMT (client observé 172.16.90.2).

Le paquet serveur 1.0.12 est installé sur SRV-25, MSI signé vérifié et sortie Windows Installer 0. Source : e121f1686f64182dd7357ff09e6c56aef860305b. Empreinte MSI : D4D9418D697A20ACFBC2E1B6B57806DEAB93BF565A2DC6D3621F9AF55F1F9C8E.

L’ancien stockage ne permettait que HTTP loopback. La configuration accepte maintenant un endpoint HTTPS explicite, un certificat existant épinglé par SHA-256 dans LocalMachine/My et des sous-réseaux distants autorisés. La sélection exige clé privée, dates valides et EKU Server Authentication ; aucune clé n’est exportée ni générée. TLS 1.2/1.3 est activé pour la console. Le filtre CIDR est appliqué avant l’authentification ; les contrôles Host/Origin et les cookies HttpOnly/SameSite sont conservés, avec Secure en HTTPS. Aucun paramètre HOME.BZH n’est codé en dur dans cette capacité générique.

La configuration effective autorise le réseau 172.16.90.0/24 et la boucle locale. La règle dédiée `Kermaria-Commercial-Admin-HTTPS-9443-MGMT90` autorise uniquement TCP9443, programme Kermaria.ControlApi.exe, adresse locale 192.168.100.225, source MGMT. L’ancienne règle visant TCP5090 n’a pas été modifiée. Aucun changement UniFi, SSTP/443 ou SoftEther SRV-24.

Vérifications : compilation sans avertissement ni erreur, 35 contrôles locaux HTTP/contrats réussis, signature et empreinte du MSI identiques sur le poste de construction et la cible. Depuis MGMT, le client HTTPS a validé le certificat et activé la révocation en ligne, sans callback permissif : GET product=200, GET configuration sans session=401, POST login avec origine invalide=403. Une connexion depuis un autre VLAN n’a pas été essayée ; la restriction est vérifiée dans les règles et le filtre applicatif, avec les cas CIDR locaux couverts par les tests.

Le compte, le sel, le condensat de mot de passe et les itérations ont été comparés en mémoire avant/après et restent identiques. Aucune de ces valeurs n’est exposée ici. L’historique métier conserve SHA-256 12FB4F37E393FD976CBAE8F0B629958274F5D77481E9BA63F098ACECDD9CD372.

Retour arrière limité à l’accès : arrêter le service de gestion, restaurer le fichier `administrator-access.json` sauvegardé sur la cible dans `C:\ProgramData\KermariaVPN\Backups\https9443-before-1012\data`, conserver ses ACL privées, retirer uniquement la règle dédiée ci-dessus, redémarrer le service. La version 1.0.12 conserve la compatibilité avec HTTP127.0.0.1:9443. Ce retour arrière n’a pas été exécuté, car l’accès HTTPS est vérifié. Il ne restaure aucun ancien journal de politique et ne modifie pas les objets métier.

Cette vérification concerne l’administration Web uniquement. Elle ne qualifie ni tunnel VPN, ni session KVP, ni trafic L2/L3, HA ou distribution des mises à jour. La signature du paquet repose encore sur la PKI interne existante.
