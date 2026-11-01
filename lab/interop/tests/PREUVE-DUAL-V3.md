# Deux clients QUIC V3 — LAB_ONLY

Le 1er novembre 2026, `./lab/interop/tests/run-dual-v3.ps1` a construit le véritable `kvp-server-lab` dans WSL et exécuté deux sessions .NET Windows simultanées dans un même processus. Chaque session possède un certificat client, une liaison KVP3 et un relais indépendants. Les sockets UDP côté WSL utilisent des ports source distincts, vérifiés avant la connexion et relevés dans la sortie. Le trafic traverse la boucle locale Windows, deux relais TCP encadrés Windows–WSL, puis la boucle locale WSL : l'infrastructure virtuelle interne de WSL peut intervenir.

Avec une politique Ed25519 v2 autorisant les deux directions entre les ports 1 et 2 du même hub et de la même organisation, le banc a vérifié les MAC `02:00:00:00:00:01` et `02:00:00:00:00:02`, le VLAN virtuel 10, des identifiants de session distincts et la réception exacte de deux trames Ethernet de 60 octets, une dans chaque sens. L'usurpation par le port 1 de la MAC du port 2 a été refusée et journalisée. Avec une nouvelle politique sans ACL, aucune des deux trames n'a été reçue pendant une fenêtre bornée de 500 ms. Ce dernier résultat est limité à la fenêtre observée.

La [sortie finale](evidence-dual-v3.txt) conserve le build, les ports et les événements du serveur. Une tentative de relais localhost a échoué pendant cette répétition ; l'essai a réussi à la tentative suivante. Une [répétition antérieure](evidence-dual-v3-before-cleanup-fix.txt) conserve deux échecs de relais en scénario autorisé et un en isolation avant succès. Un [échec indépendant](evidence-dual-v3-relay-failure.txt) conserve le délai dépassé dans le relais ; lors d'un échec précédent, `run-dual-v3.ps1` a retourné le code 1. Le script ne transforme pas un échec du programme en succès et les trois tentatives de connexion sont bornées.

Après des terminaisons forcées antérieures à l'amélioration de l'arrêt, deux répertoires WSL du banc contenant des clés de test ont été trouvés puis supprimés de façon ciblée après vérification de leur chemin et de leur contenu. Le banc demande désormais d'abord l'arrêt normal du helper avant de le terminer de force si nécessaire. Après l'exécution finale, les contrôles ciblés n'ont trouvé aucun processus `kvp-server-lab`, répertoire WSL `kvp-dual-v3-server-*`, répertoire Windows `kvp-dual-v3-lab-*` ou clé CNG utilisateur `KVP-DualV3-LAB-*`. Aucun certificat ni clé temporaire n'est archivé dans le dépôt.

Empreintes SHA-256 relevées après l'exécution finale :

| Source ou binaire | SHA-256 |
|---|---|
| `dual_v3.cs.test` | `c2ae13693e3f3ebaaa559b111d0206ec16c9e03a3fd759c83653abfde82ee4db` |
| `dual_v3_server.py` | `9c69224e3f4b63cbafdcfbccb6a8659ebdba2ac2160e223abaff7dec86c55dee` |
| `DualV3.csproj` | `25ee8716dc2e6deb43938ffa3423d52a177f268432a8bf61062959501b28bc10` |
| `DualV3.dll` exécutée | `94e28803042895e1e411139deb6121590c9f5bb2c59a72deae09a04501656fc5` |
| `FullServerRelay.cs` | `d2fd1af422f14d5c1ef4ec93f13014bfc952abc91c66dad3e2f46e3d0bea5c71` |
| `kvp-server-lab` Linux exécuté | `71d0871ce0dc7407768253a9d03b9388991e2128904d9a94c76af3d2767a158b` |

Les sources du serveur et du transport utilisées sont celles présentes au commit `b8283e1` ; les fichiers de ce nouveau banc étaient alors non suivis et sont identifiés par leurs empreintes ci-dessus. Cet essai valide une commutation applicative en laboratoire. Il ne valide ni un pilote NDIS, ni des piles réseau de deux Windows, ni ARP/ping de deux VM, ni un chemin UDP natif de bout en bout entre ces VM.
