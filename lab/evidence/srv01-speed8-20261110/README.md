# SpeedTest natif sur SRV-01 — 8 vCPU et 4 Gio par VM

**PASS laboratoire le 10 novembre 2026.** Une campagne complète, de 19 h 14 à 19 h 21, heure de Paris, a mesuré WireGuard, IKEv2 et L2TP/IPsec entre deux invités Hyper-V de SRV-01. Le processus natif et la tâche SYSTEM terminent avec le code zéro. Les 32 enregistrements TCP correspondent exactement côté client et serveur : 24 mesures utiles et huit échauffements exclus.

## Résultats

Débits TCP utiles en Mbit/s, médiane de trois passages de 15 secondes. Les parenthèses donnent le minimum et le maximum observés.

| Chemin | Client vers serveur | Serveur vers client |
|---|---:|---:|
| Référence sans tunnel | 4 149,04 (3 877,08–4 362,29) | 9 645,82 (8 705,18–12 953,65) |
| WireGuard | **1 551,35** (1 529,39–1 592,14) | **2 865,15** (2 761,75–2 907,36) |
| IKEv2 | **571,64** (567,42–579,59) | **638,87** (593,79–660,88) |
| L2TP/IPsec | **324,75** (311,29–329,21) | **273,69** (257,14–274,61) |

CPU médian total de la VM cliente, normalisé sur ses huit processeurs : WireGuard 19,91 / 27,96 %, IKEv2 11,77 / 26,64 %, L2TP/IPsec 14,18 / 18,81 %, dans le même ordre de directions. Cette moyenne ne permet pas d'identifier le cœur ou le composant limitant.

## Machines et isolation

- Hôte vérifié : `KERMARIA-SRV-01`, SMBIOS `4c4c4544-004c-4e10-8053-b7c04f563333`.
- Client `KVP-SPEED8-CLIENT-20261110`, VM `d65dce9c-1f70-4285-b57d-f2cbeb847b72`, Windows Server 2025 x64 ; nom invité `KVP-SPEED8-CLI`, SMBIOS réel `ad8b4d49-9fc3-420a-885f-636d2980675c`.
- Serveur `KVP-SPEED8-SERVER-20261110`, VM `f4a2b1ce-d6e3-46c1-9318-7079afdd1765`, Linux avec strongSwan, xl2tpd et WireGuard ; SMBIOS réel `ee094c5c-0dd3-49cc-b040-d5a3a8811dea`.
- **Huit vCPU, 4 294 967 296 octets de RAM fixe chacun**, mémoire dynamique désactivée. Windows reconnaît huit processeurs et 4 294 496 256 octets ; Linux huit processeurs et 4 103 315 456 octets après réservations du noyau.
- Une carte par invité, même switch `KVP-SPEED8`, type **Private**, ID `610823e6-33aa-49dd-9772-bb9251439b64`. Aucun bridge physique ni raccordement à un VLAN de production.
- Transport `198.18.90.0/30` ; pairs serveur/client `10.254.84.1` / `.2`, `10.254.85.1` / `.2`, `10.254.86.1` / `.2` ; routes clientes limitées à l'adresse du pair serveur `/32`.

Les fichiers `topology-before.json` et `topology-after.json` montrent les ressources et l'isolation. Leur empreinte canonique des adresses et routes L3 de l'hôte est identique : 12 adresses, 46 routes. Cette comparaison porte précisément sur ces propriétés observées ; elle n'est pas un audit exhaustif de HOME.BZH.

## Méthode et preuves

Un seul flux TCP à la fois, blocs aléatoires de 256 Kio, en-têtes exclus des octets utiles. Échauffement de deux secondes avant chaque série, puis trois passages de quinze secondes dans chaque sens pour la référence et chacun des trois protocoles. Identifiants de test uniques ; octets, trames, répétitions, direction et durée de réception vérifiés aux deux extrémités.

Le banc appelle le chemin réel `NativeClientSession` sous SYSTEM et les moteurs Windows natifs, avec délégation signée `LAB_ONLY`. Les trois connexions ont atteint leur état natif, réussi trois pings vers leur pair, transporté les mesures TCP, puis été déconnectées normalement. Cette campagne de débit n'exécute pas le scénario de révocation de la précédente recette.

- `native-results.json`, `native-output.txt`, `native-exit.json` : événements, mesures et code de sortie réels du processus. La fin UTC est `2026-11-10T18:21:26.9670159Z`.
- `server-results.json` : 32 enregistrements appariés et ressources Linux effectives.
- `summary.json` : synthèse validée, ressources, topologie et contrôle final réseau.
- `protocol-traces.log.gz` : journal serveur complet compressé sans modification du contenu ; `protocol-proof.json` en vérifie les observations. Parmi 801 échantillons : 47 montrent IKEv2 établi avec Child-SA tunnel installé ; 48 montrent IKEv1/L2TP avec ESP transport installé ; 47 montrent PPP actif avec compteurs ; 166 montrent poignée de main WireGuard et trafic dans les deux sens. Les compteurs WireGuard maximaux dépassent 9,65 Go reçus et 17,64 Go émis.
- `final-network.json` : zéro adresse native cliente, zéro route vers les trois pairs, zéro carte WireGuard active, zéro processus de banc restant, résultat de tâche zéro.
- `public-binaries.json` : empreintes des exécutables, bibliothèques et scripts publics. La DLL officielle WireGuard est signée et contrôlée par SHA-256.
- `client-disk-transfer.json` et `client-observations.json` : transfert et observations initiales du démarrage ; le second fichier décrit le premier lancement, pas le résultat final de la campagne.
- `final-state.json` : les deux VM sont arrêtées proprement après collecte ; leurs disques sont conservés. Les artefacts clients sont protégés par ACL et le partage temporaire de transfert est absent.

Validation reproductible depuis la racine du dépôt :

```powershell
python lab/srv01-parent/summarize_hyperv_speedtest.py --before lab/evidence/srv01-speed8-20261110/topology-before.json --after lab/evidence/srv01-speed8-20261110/topology-after.json --completion lab/evidence/srv01-speed8-20261110/native-exit.json --client lab/evidence/srv01-speed8-20261110/native-results.json --gateway lab/evidence/srv01-speed8-20261110/server-results.json --final-network lab/evidence/srv01-speed8-20261110/final-network.json --client-machine-id ad8b4d49-9fc3-420a-885f-636d2980675c --output lab/evidence/srv01-speed8-20261110/summary.json
python lab/srv01-parent/validate_protocol_trace.py --trace lab/evidence/srv01-speed8-20261110/protocol-traces.log.gz --output lab/evidence/srv01-speed8-20261110/protocol-proof.json
```

## Limites et incidents de préparation

Le premier paquet de configuration a été refusé avant toute connexion : deux champs de préparation ne correspondaient pas au schéma JSON strict du banc. Le générateur a été corrigé pour émettre uniquement les champs admis ; le lecteur strict n'a pas été assoupli. Le paquet signé `native-speed8-02.iso` a ensuite exécuté la campagne complète. Les journaux de préparation et nettoyage de cette campagne ne contiennent aucune erreur.

Les traces `swanctl` contiennent des avertissements de plugins facultatifs absents et de nombreux renouvellements de Child-SA. Les états installés observés utilisent ESP AES-256-CBC/HMAC-SHA-256 ; aucune autre suite n'est qualifiée par ce test.

Il s'agit d'un banc local sur switch virtuel privé d'un hôte partagé, pas d'un Speedtest Internet ni d'un essai WAN. La référence est asymétrique et variable, particulièrement en réception : aucun ratio unique de surcoût VPN n'est déduit. L'ancien banc QEMU changeait aussi d'hôte et de virtualisation ; la différence de débit ne peut pas être attribuée aux seuls vCPU ou à la RAM. Cette recette ne vaut pas qualification de production, Windows 11, interface WPF/MSI, serveur Windows RRAS, résilience SCM, DNS, IPv6 ou concurrence hostile du rollback réseau.
