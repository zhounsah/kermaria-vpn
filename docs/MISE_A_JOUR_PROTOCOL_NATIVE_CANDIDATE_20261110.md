# Candidat client protocoles natifs 0.7.0

> **Publication effectuée le 10 novembre 2026 à 20 h 43, heure de Paris :** candidat 0.7.0 enregistré, approuvé et publié dans le catalogue de SRV-25, révision 1, séquence 1. Aucun rollout créé et aucune installation cliente exécutée : l'utilisateur lancera son essai depuis la console. SHA-256 MSI `7A72E2BBFB0791C733933763E4ABFE81633A84C71A5A01B0AE5E0B5EA83ED74B`. Les protocoles natifs serveur Windows **ne sont pas activés** ; les garde-fous LAB_ONLY du client restent présents. [Preuve API](../ops/native-production/evidence/client070-publication.json). Les paragraphes suivants décrivent la construction initiale, avant cette publication.

Le MSI signé est un candidat privé **non publié et non installé**, destiné à l'intégration par le responsable du lot. Le choix IKEv2, L2TP/IPsec et WireGuard et leurs moteurs ont été testés en laboratoire ; les profils et autorisations natifs de production ne sont pas intégrés. Les garde-fous LAB_ONLY, dont la restriction d'adressage `198.18.0.0/15`, restent actifs. Le modèle d'identité visé reste Kerberos et droits Kermaria, sans identité VPN distincte.

Le SDK explicite `-WireGuardSdkDirectory` doit contenir `bin/amd64/wireguard.dll` et `LICENSE.txt` issus du SDK WireGuardNT 1.1. Le build vérifie leurs empreintes, ainsi que la signature Authenticode WireGuard LLC de la DLL ; il inclut les fichiers sous `service`. Il vérifie aussi Wintun, exige la présence de `Kermaria.NativeVpn.dll`, signe les binaires Kermaria et inventorie les sources NativeVpn. Le SDK officiel utilisé provient de `https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip`, archive SHA-256 `DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE`.

Le manifeste du candidat est à côté du MSI dans `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\client-protocols-20261110\candidate-0.7.0-r2`. Il porte le scope `ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED`, le commit et l'état modifié des sources, les fichiers et les empreintes. Les ACL observées limitent la sortie à l'utilisateur, SYSTEM et Administrateurs. Aucun profil de laboratoire ni clé privée du banc ne provient du SDK ou du répertoire de payload de test.

Vérifications exécutées, sans installation :

```powershell
python windows/msi/active-l3/Test-Structure.py <chemin-msi> 0.7.0
windows/msi/active-l3/Test-Manifest.ps1 -Directory <repertoire-candidat> -ExpectedCommit cc6dfd3f0e72385709f2790d36ea21b8800110a2 -SourceRoot <worktree>
```

La structure conserve l'UpgradeCode, cinq services et le mécanisme d'upgrade majeur ; aucune cible ProgramData n'est déclarée dans les tables inspectées. Cela ne démontre pas la préservation des profils et paramètres lors d'une vraie mise à jour, ni le fonctionnement de l'updater et de son retour arrière. Une mise à jour via la console et des essais bout en bout, avec admission et profils de production, restent à qualifier séparément avant publication.

La signature utilise le certificat local déjà employé pour le 0.6.1, sans export de clé privée. L'état détaillé, l'empreinte du MSI et les limites sont dans `windows/msi/active-l3/STATUS-PACKAGING.md`.
