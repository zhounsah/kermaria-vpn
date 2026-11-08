# V2-12 — mise à jour native du client actif, 8 novembre 2026

## Périmètre et état de reprise

La campagne conserve les acquis Wintun/QUIC et ICMP 3/3 par sens rapportés dans le passage de relais. Elle ne répète pas la qualification native du protocole. Computer Use reste arrêté. Les suppressions V2-11 refusées, les checkpoints destinés à les contourner, SRV-25 original, RDC-07, SoftEther et OpenVPN sont exclus.

Worktree : `BuildRuns/rc2-integration-20261107/source`, branche `codex/rc2-integration-20261107`. Cible native client : VM C2 `69cc8775-23ae-4651-90e7-1804cf8ad68b`, nom Windows `KVP-P10D-C2`. Serveur de laboratoire : VM `c31f4734-7a60-4851-8925-a4c70175a0e1`. Les opérations invitées utilisent PowerShell Direct depuis l'hôte existant, sans modification globale de l'hyperviseur.

## Reprise de la transaction expirée

Le commit existant `f67d9621` apporte le handle synchrone de vérification MSI et la reprise du handoff expiré. Les composants signés déjà préparés ont été déposés sur C2 le 8 novembre à 16:37:02 UTC. Les composants précédents sont conservés sous `C:\LAB_ONLY\KVP-V212-ACTIVE-20261108\recovery-f67d9621\before` dans C2.

À 16:37:03 UTC, le vrai service `KermariaVpnL3ActiveUpdate` a journalisé `expired_order_quarantined`. L'ordre séquence 6, déploiement `3f143b2a-b117-4e3d-acc6-a063f3253dc4`, son MSI et son helper restent dans `ActiveUpdate\ApplyLab\Quarantine` sous ProgramData. Le marqueur de maintenance a disparu et le service a repris l'inventaire authentifié et le polling. L'ancien ordre n'a pas été réinstallé. Le registre MSI reste alors en `0.2.0`. À 16:42:30 UTC, la sonde locale SYSTEM a obtenu `Status=Idle`, `Result=accepted`, code de tâche 0.

Cette observation constitue un échec préinstallation suivi d'une reprise native. Elle ne démontre pas un rollback Windows Installer après remplacement de fichiers.

## Identités des paquets

Le client A précédemment installé manuellement porte `ProductVersion=0.2.0`, ProductCode `{A4F83650-E784-4F4F-AE60-0A93FDB1B400}`. Son MSI conservé `A-final-0.2.0.msi` a le SHA-256 `4BCD7A4B6C6E97B0E3277A38BC3D97F1D58C893C827743FA2ECA8FFCC68FDA6A`. Les corrections updater de reprise ont été provisionnées séparément sur cette installation A : il faut conserver cette distinction pour reproduire la campagne.

Le MSI `0.2.1` original est immuable dans le serveur, SHA-256 `D11C9717B2C2A125F4CF2C3648421603F2282ED2D50583FC261663DA35C64532`. Le candidat corrigé reconstruit sous la même version a été écarté de la publication pour ne pas réassocier une version existante à un autre contenu.

Le nouveau B porte `ProductVersion=0.2.2`, source propre `aabdf176e49659c30a3fcd8192d577f67d83b4d3`, MSI SHA-256 `699E779704090910A9806F020C8A5E528EE06D596CAC8DEFA274FBDAF23D0153`. Le manifeste de build et la signature Authenticode ont été conservés avec le paquet. Le signataire LAB est `77931DA59EA5084AA8538C084B816C2CBFEEA034`. La confiance de laboratoire ne constitue pas une signature de distribution publique.

## Preuves et collecte

Les preuves de cette reprise sont conservées hors Git dans `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-12-active\evidence-reprise-20261108` ; les paquets, manifestes, preuves et identités préparés précédemment ne sont pas supprimés.

`lab/v2-12/Collect-ActiveUpdateEvidence.ps1` relève l'état des services Windows, les événements Application et MsiInstaller, le registre produit MSI, la maintenance, les journaux du helper, la présence des processus MSI et la signature/empreinte du paquet téléchargé. Il n'interroge pas `Win32_Product` et ne déclenche aucune réparation MSI.

`lab/v2-12/Invoke-ActiveControl.ps1` réutilise exclusivement la tâche de sonde SYSTEM déjà préparée dans C2, avec les quatre opérations de contrôle autorisées et un contrôle de fraîcheur de la réponse. Une réponse `accepted` seule ne prouve pas une connexion ; le contrôle final doit lire `Connected` et les éléments natifs de session correspondants.

## Qualification restant à consigner

Au moment de ce relevé, la publication du nouveau B et le cycle automatique complet restent en cours. Aucun succès Windows Installer, résultat `installed` acquitté, reconnexion de B ou redémarrage post-installation n'est encore revendiqué ici. Le diagnostic de l'installateur serveur et sa qualification sont suivis séparément dans `V212_INSTALLATEUR_SERVEUR_REPRISE_20261108.md`.
