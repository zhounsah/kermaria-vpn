# Phase 10D — raccordement de contrôle QUAL au relais, LAB_ONLY

**Périmètre autorisé :** uniquement `KVP-P10-NDIS-QUAL-01` et le switch privé de contrôle déjà utilisé par `KVP-P10-NDIS-TEST-01` et `KVP-P10-SERVER`. Cette étape prépare un chemin de contrôle QUAL ↔ relais ; elle ne fournit pas un second client DATA_TRIAL ni une preuve QUIC/NDIS. Aucune VM `KERMARIA-SRV-*`, interface de production, VLAN ou fichier permanent n'est dans le périmètre. L'autorisation explicite de modifier la topologie des VM de laboratoire et l'exclusion de la production ont été données dans la conversation du 4 novembre.

## État initial vérifié avant changement

Relevé Hyper-V en lecture seule à `2026-11-04T06:29:22.7259503Z`, code natif 0 :

| Objet | Identité et état initial |
| --- | --- |
| QUAL | VMId `40900de7-8bf6-434e-8575-e626c52ecd14`, Gen 2, Running. Son unique carte synthétique `Network Adapter`, ID `Microsoft:40900DE7-8BF6-434E-8575-E626C52ECD14\EF7D2492-9C26-43C2-9C52-5687301B5113`, MAC `00155D00D44C`, reste sur `vSwitch-KVP-P10-NDIS-QUAL-01` (`34a71977-6075-4bac-a93c-4946d1e8905c`, Private). |
| Switch de contrôle A | `vSwitch-KVP-P10-NDIS-TEST`, ID `b1d46dbf-e293-474a-a455-07abfa885d3d`, Private, membres observés : A `d581af1b-7270-4374-a5db-fe4f71283374` et relais `c31f4734-7a60-4851-8925-a4c70175a0e1`. |
| Switch de contrôle B | `vSwitch-KVP-P10-B`, ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`, Private, membres B `6ccfd791-95fb-407e-8836-0f16d4f20d7e` et relais. Il n'est pas modifié. |
| Invité QUAL | À `06:28:06Z`, carte synthétique MAC `00-15-5D-00-D4-4C`, APIPA `169.254.250.112/16` ; miniport Kermaria `Ethernet 2`, MAC `C6-6D-DD-FE-5A-FB`, `Disconnected`, APIPA `169.254.129.35/16`. Aucune route IPv4 par défaut, forwarding désactivé, NAT absent ; service Kermaria `Stopped`, Manual. |
| Invités A/B/relais | A `198.18.10.2/24` vers relais `198.18.10.1/24` ; B `198.18.20.2/24` vers relais `198.18.20.1/24`. Pas de route IPv4 par défaut, forwarding désactivé ni NAT dans les relevés PowerShell Direct à `06:27–06:28Z`. |

F: dispose de `4 631 891 795 968` octets libres, santé `Healthy`, à `06:29:22Z`. `C:\ISO` contient des ISO Windows 11 et Server 2025 ; disponibilité, provenance et licence effectives des systèmes cibles ne sont pas qualifiées par la seule présence de ces fichiers. Aucune sauvegarde restaurée sur copie n'est revendiquée.

## Changement borné et arrêt

Avant exécution, revalider les VMId, switch IDs, membres et état Running ci-dessus. Créer **une seule** carte synthétique nommée `KVP-P10D-QUIC-A` sur QUAL, branchée au switch privé A ; conserver intacte la carte initiale et son switch. Relever immédiatement l'ID et la MAC de cette nouvelle carte. Dans QUAL, identifier l'interface par cette MAC et lui attribuer seulement `198.18.10.3/24`, sans passerelle ni DNS. Ne modifier aucune autre interface. Vérifier ensuite la liste complète des attaches Hyper-V et les routes/forwarding/NAT IPv4 et IPv6 des invités concernés. Contrôler le chemin QUAL→`198.18.10.1` et l'absence de route directe QUAL→B et de chemin vers HOME.BZH ; un ping n'est qu'un témoin de contrôle.

Si le VMId, switch ID, les deux membres existants, l'absence d'adresse `.3`, l'accès PowerShell Direct ou l'état de protection diffèrent du relevé, arrêter avant ajout. Si l'interface nouvellement ajoutée se révèle connectée à un autre switch ou crée une route/liaison non prévue, cesser les essais, relever les journaux et appliquer le retour ciblé après identification. Le service Kermaria reste arrêté durant ce raccordement.

## Retour arrière ciblé, applicable à cette seule carte

Conserver avant/après les IDs exacts, MAC, IP, routes, attaches et codes natifs hors VM. Sur QUAL seulement, sous contrôle de VMId et de l'ID de la **nouvelle** carte `KVP-P10D-QUIC-A`, retirer l'IPv4 `198.18.10.3` de l'interface invité identifiée par MAC, puis retirer cette seule carte Hyper-V. La carte initiale `Network Adapter` doit encore pointer vers `vSwitch-KVP-P10-NDIS-QUAL-01` avec le même ID/MAC. Relever ensuite les interfaces et routes invité, les membres des trois switches et l'état des VM A/B/relais ; comparer à la table initiale. Ne supprimer aucun pilote, fichier, checkpoint ou switch. Un écart inexpliqué ferme la suite et demande un diagnostic ; aucun retour par ancien checkpoint n'est présumé sûr.

Cette procédure est **documentée avant la modification** ; elle est ciblée sur un ajout réversible. Elle ne qualifie pas les opérations destructives sur pilote ni la restauration Hyper-V, qui restent soumises aux gates du [plan de campagne](PHASE10D_CAMPAGNE_NATIVE_REPRISE_20261104.md).
