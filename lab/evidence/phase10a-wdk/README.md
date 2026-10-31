# Phase 10A — compilation et limites du miniport NDIS `LAB_ONLY`

Campagne du 1er novembre 2026 dans la seule VM de construction `KVP-WDK-BUILD-LAB`, par PowerShell Direct authentifié. Chaque archive source a été figée à un commit et vérifiée par SHA-256 dans l'invité avant extraction dans un **nouveau** dossier `C:\LAB_ONLY`. L'hôte a vérifié l'UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631` et le vSwitch `Private`. EWDK `ge_release_svc_prod1.26100.6584`, SDK/WDK `10.0.26100.0`, MSVC `19.44.35209`, MSBuild `17.14.10.27608`. Aucun ISO téléchargé ou haché, aucun pilote signé, chargé ou installé.

| Source | Debug x64 | Release x64 | InfVerif `/w /v` | Conclusion |
|---|---:|---:|---:|---|
| [`8c3baf7`](../phase9-wdk-runs/p10a-wdk-01/summary.json) | 0 | 0 | 0 | `MiniportInitializeEx` provisionné, OID et helpers TX/RX compilés ; aucun chemin de service activé. |
| [`52e9504`](../phase9-wdk-runs/p10a-wdk-02/summary.json) | 0 | 0 | 0 | Pool NBL de réception par instance compilé, sans injection RX. |
| [`bce1cd0`](../phase9-wdk-runs/p10a-wdk-03/summary.json) | 1 | 1 | 0 | `NET_BUFFER_LIST_SOURCE_HANDLE` absent du WDK réel (`C4013`, `C2106`) ; correction vers le membre `SourceHandle`. |
| [`4f93174`](../phase9-wdk-runs/p10a-wdk-04/summary.json) | 0 | 0 | 0 | Affectation `nbl->SourceHandle` compilée. |
| [`6878724`](../phase9-wdk-runs/p10a-wdk-05/summary.json) | 1 | 1 | 0 | `stdint.h`/`vcruntime.h` incompatibles avec les en-têtes noyau sous `/WX` (`C4083`, `C4005`) ; types WDK isolés. |
| [`51b504a`](../phase9-wdk-runs/p10a-wdk-06/summary.json) | **0** | **0** | **0** | Miniport, pool RX et parseur IPC passif compilés ; **0 avertissement et 0 erreur** dans les deux builds, `INF is VALID`. |

Les [journaux Debug](../phase9-wdk-runs/p10a-wdk-06/Debug.log), [Release](../phase9-wdk-runs/p10a-wdk-06/Release.log) et [InfVerif](../phase9-wdk-runs/p10a-wdk-06/InfVerif-w.log) finaux montrent ces résultats. Les archives et [manifestes de source](source-51b504a/source-manifest.txt) sont conservés ; les binlogs bruts restent dans l'invité et en copie locale hors Git. Les copies textuelles Git sont normalisées uniquement pour les espaces finaux ; l'INF candidat conserve exactement les octets de l'INX.

## Artefacts finaux dans la VM

Sous `C:\LAB_ONLY\wdk-p10a-wdk-06\source\windows\driver\x64` :

| Mode | SYS | PDB pilote |
|---|---|---|
| Debug | `KermariaVpnLabScaffold.sys`, 12 800 octets, SHA-256 `FB4544D0F9D11D6DC52CA97D810C37A875F723F83C3F46F8EA555EC8A213C9CC` | `KermariaVpnLabScaffold.pdb`, 495 616 octets, SHA-256 `A3452F7F6B37ADF74C58D316AFA750DFA8905C020571508517F25916316F132E` |
| Release | `KermariaVpnLabScaffold.sys`, 12 800 octets, SHA-256 `8A49D383320F609A4E7FFEBB7EA52D9EA81E77AA7FA7C39519387A8C3D17A01D` | `KermariaVpnLabScaffold.pdb`, 495 616 octets, SHA-256 `083EF50FB144B7A9ECDDC2B494D6B6F2B79C3AE2FC83EFEE00B2B84352756220` |

Le WDK a aussi créé un `vc143.pdb` de compilation dans chaque mode ; les chemins, tailles et hashes complets figurent dans le [résumé machine](../phase9-wdk-runs/p10a-wdk-06/summary.json). Le candidat `KermariaVpnLab-candidate.inf` est validé par InfVerif. **Aucun CAT** n'a été produit et les SYS sont `NotSigned` selon la lecture dans l'invité. Les binaires restent dans la VM : le refus d'accès à l'export SYS rencontré en phase 9 n'a pas été contourné.

## Ce que ce résultat permet et ne permet pas

- `KvpInitialize` ne retourne plus volontairement toujours un échec. Il exige une `NetworkAddress` LAA unicast de six octets, refuse une valeur absente/invalide et les collisions entre instances Kermaria actives, prépare les ressources, le contexte et les attributs NDIS, puis entre en état initial déconnecté/pausé. Pause, restart, halt, shutdown et retrait surprise sont codés ; leur comportement **en exécution Windows n'est pas testé**.
- Les OID MAC/MTU, filtres, statistiques et modération d'interruption non prise en charge sont implémentés et compilés. Les compteurs de succès ne sont pas inventés. Le callback TX complète et rejette les NBL quand aucun moteur n'est attaché ; la file TX multi-NB et l'indication RX utilisent de vrais types et fonctions NDIS dans le projet, mais restent **non raccordées** à un service. Le pool NBL RX existe par instance, sans point d'injection externe.
- Le parseur `KVK1` versionné et borné compile sous WDK et passe les tests C/.NET en espace utilisateur ; il ne fournit **aucun objet de périphérique, IOCTL, ACL ou authentification noyau**. Le service Windows ne se connecte pas au pilote et WPF n'affiche aucun faux état connecté.
- Le [pré-provisionnement `NetworkAddress` avant première initialisation](../phase10-prep/NETWORKADDRESS-BLOCAGE.md) n'a pas de séquencement validé pour deux instances racines. Les deux VM de test, le serveur lab, le catalogue, la signature acceptable sous Secure Boot/HVCI, les essais Driver Verifier/HLK et le retour arrière vérifié restent à établir. Aucun ARP, ICMP, TCP ou UDP Windows n'a été observé à travers Kermaria.

Les six builds sont une **preuve de compilation** et d'analyse INF, pas une preuve de fonctionnement du miniport. L'installation dans une VM de test attend une autorisation explicite distincte après présentation des cibles et du retour arrière.
