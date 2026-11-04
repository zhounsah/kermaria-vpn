# Publication de l'agent avec correctif de révocation — LAB_ONLY

Le 4 novembre 2026, publication locale du service Windows depuis le commit source `10fd4d89313f7df3f222deb941013385eedb4218`, qui contient `f6370c2` et `e697722`. Le correctif ajoute le diagnostic de l'échec de révocation et au plus six tentatives finales espacées de 50 ms uniquement pour l'erreur Win32 170 ; une réponse finale ambiguë ou négative maintient la quarantaine. La cause des événements historiques `early_revoke_unconfirmed` reste inconnue et l'effet du correctif sur un pilote chargé n'a pas été mesuré.

## Publication et preuves

Depuis un worktree propre de ce commit, avec le SDK .NET `10.0.403` :

```powershell
dotnet publish windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -r win-x64 --self-contained true --artifacts-path C:/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/p10-agent-publish-revoke-20261104/artifacts -o C:/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/p10-agent-publish-revoke-20261104/LAB_ONLY-publish --nologo
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10e-revoke-diagnostic
```

Les deux commandes ont rendu **0**. La publication autonome `win-x64` inclut le runtime `Microsoft.NETCore.App 10.0.14`, 192 fichiers, et se trouve localement dans `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-agent-publish-revoke-20261104\LAB_ONLY-publish`. Les journaux et le [manifeste de tous les fichiers](../lab/evidence/phase10-realdata-trial/agent-publish-revoke-20261104/manifest.json) conservent commandes, tailles, SHA-256, SDK et statut Authenticode observé. Les binaires restent hors Git.

| Fichier | Taille | SHA-256 | Authenticode local |
|---|---:|---|---|
| `Kermaria.Agent.exe` | 162 304 | `914E4D93B6BF7B3987BF3296C322CAEC9C86315ADCA5DAAE5A00430256E74175` | `NotSigned` |
| `Kermaria.Agent.dll` | 173 056 | `E48326CFDD5DB1348564D6E7E429E08D55FBEE81B0C7CF4312088DFB80B3FEA3` | `NotSigned` |
| `msquic.dll` | 537 400 | `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61` | `Valid`, Microsoft Corporation, certificat `AB172913A2960A224809EE8A0C371CD47A079B72` |

Les tests ciblés vérifient notamment l'enregistrement du code natif, la reprise bornée sur occupation avec requête identique et la quarantaine sur occupation persistante ou refus. Ils utilisent des doubles : ils ne démontrent ni exécution SCM ni effet IOCTL/NDIS natif. Aucune VM ni aucun pilote n'a été modifié par ce chantier ; l'agent publié n'a pas été exécuté comme service.

## Préparation d'un déploiement ultérieur

Sur C2 ou QUAL uniquement après identification de la VM et de son GUID, vérification des attaches privées et de l'isolation, qualification de la signature du paquet pilote exact et restauration vérifiée sur la cible jetable concernée :

1. Relever le miniport PnP, sa MAC réelle et le paquet pilote installé ; enregistrer la configuration du service existant, son compte, chemin, SID, actions de récupération SCM, paramètres LAB_ONLY et certificats publics. Conserver une sauvegarde vérifiable des fichiers et de la configuration du service, ainsi que la procédure de retour au service antérieur. Contrôler la politique d'exécution applicable aux binaires non signés sans la modifier pour forcer l'exécution.
2. Copier **l'ensemble** des 192 fichiers dans un nouveau dossier LAB_ONLY réservé à l'invité ; comparer chaque taille et chaque SHA-256 au manifeste, et vérifier sur l'invité la signature Microsoft de `msquic.dll`. Arrêter en cas de différence ou de politique refusant ces binaires. Conserver `msquic.dll` à côté de l'exécutable.
3. Sur service arrêté, appliquer une configuration SCM ciblée et réversible vers le nouveau dossier, en gardant le compte et le SID nécessaires au contrôle du pilote ; ne pas activer de reprise automatique non qualifiée. Provisionner les seules identités et paramètres LAB_ONLY correspondants à la MAC observée, et conserver les secrets hors journaux et Git. Ne pas réutiliser le profil d'une autre MAC.
4. Contrôler à nouveau l'identité, les empreintes, la configuration SCM, l'accès aux certificats et le retour arrière avant de démarrer. Enregistrer les événements locaux, compteurs et résultat final de révocation. Toute erreur ambiguë ou absence de confirmation maintient la quarantaine ; un état `Connected` ou un `RX_PUSH` accepté seul ne prouve pas une livraison Ethernet.
5. Pour revenir en arrière, arrêter et laisser drainer le service, confirmer sa révocation, remettre son chemin et sa configuration SCM sauvegardés, puis vérifier hashes, identité, état et démarrage selon la procédure propre à la cible. Une révocation non confirmée ou un drainage bloqué interrompt l'opération ; appliquer seulement la procédure de restauration de VM déjà exercée sur cette cible.

La PKI de laboratoire et la politique serveur doivent ensuite être liées aux MAC PnP des deux clients réellement qualifiés. La preuve de transport exige les huit étapes corrélées dans chaque sens, jusqu'à la réception par Windows ; aucune n'a été produite dans ce chantier.

## Cycle de vie après validation du transport

Après preuve du transport bidirectionnel et du retour arrière applicable, exercer successivement perte QUIC et arrêt SCM, puis Pause/Restart sous trafic marqué, CLEANUP/Halt et enfin déchargement/réinstallation sur copie qualifiée. Corréler événements, état du lien, IOCTL, effets en vol, NBL et callbacks NDIS ; vérifier un seul achèvement de Pause après drainage, sans supposer un ordre de retour physique non établi. Restart exige une nouvelle admission et ne doit pas réactiver une ancienne génération. Avant une réinstallation, capturer les identités PnP, Driver Store, fichiers et configuration ; restaurer ensuite par la méthode réellement vérifiée et comparer l'état. Toute preuve manquante, opération bloquée ou révocation non confirmée reste **NO-GO**. Voir le protocole détaillé [révocation et cycle de vie](PHASE10E_EARLY_REVOKE_20261104.md).

**Statut :** publication locale et tests ciblés PASS ; signature de l'agent absente ; exécution SCM corrigée, comportement du pilote, transport Windows bidirectionnel et cycle de vie NON TESTÉS dans ce chantier.
