# Reprise native WPF et Web Admin — 5 novembre 2026

## Périmètre et résultat

Branche `lab/p10-realdata-trial-01`, état initial propre `b12916a`. Les lectures natives ci-dessous ciblent exclusivement C2, QUAL et le relais DEV sur switches Hyper-V `Private`. Aucune VM, interface, route, règle pare-feu ou PKI n'a été modifiée pendant cette reprise.

**Cycle demandé : non obtenu.** C2 reste en `Quarantine` avec `revoke_unconfirmed`, son miniport est `Disconnected`, la PKI et la politique du relais sont expirées et les listeners QUIC/CRL sont absents. Le nouveau client WPF intégré sous `8c93076` n'a pas été déployé ni qualifié avec une session active. Web Admin écoute en local mais affiche une API non authentifiée et « Moteur indisponible » ; aucune confrontation de sessions actives n'est possible.

## Diagnostic natif C2

- VM C2 `69cc8775-23ae-4651-90e7-1804cf8ad68b`, `KVP-P10D-C2-DISPOSABLE-20261104`, Running, unique carte sur switch `f0e42b40-096d-4807-aa63-e3dc077f5a96` de type `Private`. Un checkpoint Standard `c64ff38c-d29f-41be-8496-582400930922` existe ; sa restauration n'est pas testée et il précède les essais actuels.
- Service `KermariaVpnLabAgent` Running/Manual, PID 4320, exécutable `C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\package\Kermaria.Agent.exe`, SHA-256 `BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0`. La DLL SHA-256 `ACBFB33ADF18DC3CAC010984A3424278A60629ED8372DCD6F319F3C07518801C` concorde avec le manifeste du paquet issu du commit `11e71196`. Miniport `Ethernet 2`, IfIndex 4, MAC `BA-E8-34-21-9C-57`, `Disconnected`.
- Journal Application C2 : `connect` accepté à 18:46:43 UTC le 4 novembre, `disconnect` accepté à 18:46:47 UTC ; les lectures `status` n'ont pas de code à 18:46:47 et 18:46:49, puis portent `revoke_unconfirmed` à 18:46:51 et 18:46:53. Ces réponses ne prouvent ni admission QUIC ni révocation noyau.
- Journal du relais `server-rev2.stderr.log` : dernière fermeture de session C2 à 18:40:38 UTC et QUAL à 18:41:10 UTC. Aucun `session_open` après 18:41:10. Le relais n'a aujourd'hui aucun processus Kermaria ni listener UDP 4433/TCP 18080. Il n'a pas de route par défaut ni forwarding.

**Cause logicielle établie dans la source du binaire C2 :** le contrôleur de `11e71196` convertit une annulation avec `finalAck=false` en `Quarantine/revoke_unconfirmed`, même si la connexion QUIC a échoué avant `ActivateLease`. `RunCoreAsync` attend l'admission QUIC avant de préparer et d'activer le bail. L'absence de session relais lors du dernier essai et le délai après le clic de déconnexion sont cohérents avec cette branche. **La cause exacte au niveau IOCTL/noyau de l'état historique n'est pas prouvée** : l'ancien paquet ne persiste pas le diagnostic typé de révocation, et aucun relevé de propriétaire noyau au moment de l'incident n'existe. La quarantaine actuelle n'a donc pas été effacée par redémarrage ou réinstallation.

## PKI, relais et Web Admin

- Profil `c2-lab` version 1 : certificat client correspondant dans `LocalMachine\My`, clé privée présente, expiration le 4 novembre à 20:14:01 UTC. Profil `qual-lab` : même échéance. Leur présence et leur clé ne prouvent pas un mTLS actuel.
- Politique relais révision 2 : expiration le 4 novembre à 19:48:01 UTC. Elle ne peut plus autoriser l'admission actuelle. Les processus QUIC et CRL sont arrêtés ; mTLS, CRL et admission **non testés** pendant cette reprise.
- QUAL `40900de7-8bf6-434e-8575-e626c52ecd14`, Running, deux cartes sur switches `Private`. Trois checkpoints présents, dont `be5334bc-f1ad-46c0-b697-582fdb0f57cb` ; restauration non testée. Le relais possède un ancien checkpoint Standard `857fa01c-42d3-4a79-80bd-de1fe42c691f`, également non restauré.
- Web Admin : `127.0.0.1:5173` et API `127.0.0.1:5088` écoutent sur le poste ; les GET sans session rendent 401. La page ouverte dans Chrome affiche « API d'administration : Non authentifiée », « Moteur indisponible » et sessions `—`. Il s'agit d'une observation de l'interface en état indisponible, pas d'une validation de connexion VPN.

La tentative antérieure de procédure CA a subi un refus d'exécution. Elle n'a pas été reformulée ni déplacée vers un autre outil. Sans nouvelle PKI et politique admises par une voie d'exécution autorisée, remettre en marche les anciens binaires du relais ne permettrait pas le cycle demandé. Aucun certificat ou secret n'a été exporté ou ajouté au dépôt.

## Code livré et vérifications

| Commit | Effet | Preuve |
| --- | --- | --- |
| `2a61770` | Journal structuré `pilot_revoke_diagnostic` avec session et résultat borné de la révocation ; aucune chaîne d'exception ou secret. | Build agent Release `-warnaserror` et suite client .NET sur doubles réussis. Aucun déploiement SCM. |
| `7d54456` | `session_cleanup_no_lease` est émis après fermeture confirmée des ressources avant toute tentative d'activation ; le contrôleur peut retourner à `Disconnected` sans attribuer une révocation inexistante. Les vraies révocations incertaines restent en quarantaine. | Suite client .NET complète réussie sur doubles, dont annulation avant admission et refus KVX1 ; build agent Release `-warnaserror`, zéro avertissement. Aucun test natif du correctif. |

Le point de retour est uniquement **inventorié**, pas validé par restauration. Les captures WPF `Connected`/`Disconnected` du nouveau binaire et la corrélation Web Admin sont absentes, car les conditions d'admission et l'état C2 interdisent une nouvelle connexion sûre. La phase 10E reste suspendue ; aucune modification HOME.BZH, SoftEther, GPO ou VLAN physique.
