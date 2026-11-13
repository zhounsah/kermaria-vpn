# Phase 10 — admission DATA_TRIAL PREPARE → ARM → COMMIT → ACTIVE

Branche `lab/p10-realdata-trial-01`, source intégrée `572a00b3eae97eb5f9bc478d480680e4a2f163bf`. Tests exécutés sur RDC-07 le 3 novembre 2026. Aucun build WDK, signature, installation, chargement de pilote ni modification de VM ou de production pendant ce jalon.

## Contrat intégré

- PREPARE : KPR1 réserve les directions au claim exclusif, au FILE_OBJECT, au nonce de bail, à l'epoch et à la génération ; KPC1 les annule et ferme le propriétaire.
- ARM : chaque tâche de `PreparedFramePumpsLab` émet KPH1 avant KVL1. L'observation est renouvelée toutes les 100 ms tant que la tâche, l'endpoint emprunté, le bail et le transport restent disponibles. Un IOCTL TX_PULL ou RX_PUSH synchrone bloqué plus d'une seconde retire l'attestation locale. RX_PUSH ne détient pas d'IRP artificiellement pendante.
- COMMIT : KVL1 exige les deux échantillons de moins d'une seconde, le même propriétaire, des ressources TX/RX et un bail courant ; le propriétaire reçoit les échéances des deux directions sous l'ordre de verrous de la transaction. KVL0 version 1, 80 octets, est rendu seulement après commit réussi. Le service parse le tuple, le numéro et l'échéance exacts.
- ACTIVE : le service lance les données après validation locale de l'ACK. Le noyau n'accorde les effets typés TX/RX qu'au propriétaire courant ; son timer ferme le lien à l'expiration d'une direction. KPC1, CLEANUP, KVX1, Pause et bail terminal révoquent ou bloquent l'ancien propriétaire. Un succès d'enfilage TX ou de copie RX est une étape locale, jamais une livraison distante confirmée.

## Résultats ciblés

| Commande | Code | Observation et limite |
| --- | ---: | --- |
| `sh windows/driver/tests/security_trial_data_closed_test.sh` sous WSL Ubuntu 26.04 | 0 | ASan/UBSan ; dispatch KPR1/KPH1 → KVL0 positif 80 octets → KPC1 retire owner, avec **propriétaire simulé** ; refus sans présence, en CLEANUP et après Pause |
| `python3 windows/driver/tests/link_owner_tuple_test.py` sous WSL | 0 | Vrai code propriétaire/session sous doublures NDIS : commit exact, référence TX/RX, échéance RX → déconnexion simulée avant fin du bail, renouvellement et révocation |
| `python3 windows/driver/tests/trial_effect_producers_test.py` sous WSL | 0 | Effets typés TX natif, TX_PULL et RX_PUSH sous banc local avec propriétaire injecté ; aucun NDIS Windows |
| `python3 windows/driver/tests/trial_admission_invariants_test.py` et `sh windows/driver/tests/trial_link_revoke_gap_test.sh` sous WSL | 0 / 0 | Contrôles ciblés d'admission, publication et révocation concurrente |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ipc-lifetime` | 0 | IOCTL TX et RX simultanément bloqués cessent d'attester après une seconde ; drainage avant fermeture du handle emprunté, avec doubles |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ack-target` | 0 | Parseur KVL0 strict, refus de rejeu et d'ACK manquant, ordre pompes/ACK et révocation avec doubles IOCTL/QUIC |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` | 0 | Régression ciblée service, bail et opt-in LAB_ONLY ; aucun SCM ou pilote réel |

`git diff --check` : code 0. Le banc de dispatch et celui du propriétaire sont séparés : ils ne démontrent pas encore la transaction complète sur un pilote compilé et chargé. Aucune trame Ethernet Windows n'a circulé pendant ces tests.

## SHA-256 de la source intégrée

| Fichier | SHA-256 |
| --- | --- |
| `windows/driver/kvp_control_device_lab.c` | `F6AA26F83C906D559FECFC9ED2B7549EF7504ABC2BB8DA56CB7A36D01334F25C` |
| `windows/driver/ndis_link_owner_trial_lab.c` | `DF17BAB5687FD1766B3C3CC33E63529AB17A314B004A2AE2ECA99D6EAD07EA8F` |
| `windows/driver/ndis_skeleton.c` | `891F6F58C3791B0E1308AB0BED60D63AA74893209AAA3F723BD029B6AE93C4ED` |
| `windows/client/Kermaria.Agent/SessionOrchestratorLab.cs` | `CF418B5BCC1E378425CA05ADC064028AC0CA3F52C4F07FA5B37D7DBB8B3D2BD0` |
| `windows/client/Kermaria.Agent/DriverFrameEndpointLab.cs` | `A3000314605223BF11BA5113488A3761FB1FCBD84893E5B0434696652C10E9AF` |

## Limite et prochaine validation

Le build EWDK antérieur (`b14808b`) ne couvre pas cette source. Il faut une campagne unique Debug/Release DATA_TRIAL, empreintes SYS/PDB, INF/CAT et gate sur `572a00b` avant toute installation. Le comportement du timer, les IOCTL de données, le drainage Pause/Halt et les transitions Connected restent à qualifier dans les VM Windows. La signature, l'installation et le chargement demandent une autorisation distincte et une voie compatible avec Secure Boot de CLIENT-B ; l'administrateur a indiqué ne pas avoir accès au Hardware Developer Center. L'isolation et les deux sessions QUIC synthétiques inter-VM déjà prouvées restent des résultats séparés, sans Ethernet NDIS réel.
