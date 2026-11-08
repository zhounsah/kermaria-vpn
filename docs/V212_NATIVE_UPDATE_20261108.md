# V2-12 — démonstrateur natif VPN et mise à jour, 8 novembre 2026

## Résultat retenu

Le cycle direct **A 0.2.4 → B 0.2.6** a été exécuté sur C2 par le service updater Windows, depuis les MSI signés issus de sources suivies propres. Le serveur a publié et approuvé B via son API administrative authentifiée ; C2 a interrogé l'endpoint HTTPS/mTLS, téléchargé et vérifié B, puis exécuté Windows Installer. Le registre MSI, le journal d'application, l'accusé et l'inventaire serveur concordent.

**GO pour le démonstrateur dans les VM préparées. Le premier déploiement réel reste NO-GO pour les points explicités plus bas.** Les acquis VPN Wintun/QUIC et ICMP 3/3 du passage de relais ont été conservés. Les contrôles réseau de cette reprise portent sur la reconnexion, la persistance et le trafic après les mises à jour ; aucune nouvelle campagne NDIS n'a été ouverte.

## Identités et preuves du cycle final

| Élément | Valeur native |
|---|---|
| Poste | C2, VM `69cc8775-23ae-4651-90e7-1804cf8ad68b`, Windows 11 Professionnel |
| MSI A | `0.2.4`, ProductCode `{5683B4D2-E91B-4DB5-A41A-09EF88EACAED}` |
| SHA-256 A | `83470D9803AEBB8F7D6F213B6D3113B81F36FFEC9B9EBB45AF3CBB861EC2D374` |
| MSI B | `0.2.6`, ProductCode `{B1DECEC3-8BB1-4DCF-BD4B-98C14FB100DA}` |
| SHA-256 B | `EC8946CC732FAB2FDFAC0B5448C4EB764D5D4F07B35B48BB1CDA26F7588359EC` |
| Sources B | `0513bb6ecf28c7819789d7dc813b23d50aeb6a6b`, sources suivies propres au build |
| Versions des binaires B | `FileVersion=1.0.2.6`, `ProductVersion=0.2.6+0513bb6…` |
| Déploiement | `229f806f-9492-46dc-883a-c800fcc27af0`, séquence `11` |
| Windows Installer | Exécution automatique à 17:51:51 UTC ; fin à 17:52:20 UTC, code `0` |
| Santé | Journal `healthy`, services client et updater `Running / Auto`, maintenance levée |
| Résultat | `installed`, événement `ed6736fb-5554-457b-bc99-a34dcc05da3d` |
| Accusé local | `6BFD996D756E1E947FB87E73ECAAFD8046E348CEFF0EB7159D58E6F4624E73BC` |
| Réception serveur | `installed / 0.2.6` à 17:52:28 UTC ; inventaire MSI authentifié `0.2.6` |

Les heures de ce rapport sont en UTC ; ajouter une heure pour Paris ce jour-là. Le journal MSI final est `msi-45f09d0e133045edb1189588e7020c8f.log`.

Le binaire A de cette dernière opération provient du MSI 0.2.4 restauré sans patch injecté : retrait de 0.2.5 et réinstallation de A ont chacun rendu `0`, avec profil conservé. La liaison de handoff enregistre bien `SourceVersion=0.2.4` et son ProductCode. B a ensuite été installé par le service, sans lancement manuel de son MSI.

## Fonctionnement hors tunnel et session active

La première montée automatique `0.2.0 → 0.2.2` s'est déroulée sans tunnel Wintun. La montée `0.2.2 → 0.2.3` a commencé avec une session QUIC active : `MaintenanceEnter` à 17:00:44 UTC, `session_stopped` à 17:00:44.811 UTC, puis seulement lancement de MSI à 17:01:08 UTC. Les codes MSI sont `0`, avec résultats authentifiés et acquittés.

Le cycle final A→B utilise la même déconnexion contrôlée. Après installation de B, le client a retrouvé le serveur QUIC, le même GUID d'interface et un ping vers le pair, sans nouvelle modification du pare-feu.

Après le reboot final de C2, les deux services sont revenus automatiquement, le produit est resté en 0.2.6 et le SHA-256 du profil est resté `68AE672A02FEDE8F9FB25EEE2765F154E32CF983E87E7923C3E027759C9496F6`. À 18:07:57–58 UTC, sans aucun Wintun actif, le service a journalisé `inventory_reported` puis `no_update_available` vers `https://10.253.20.1:5443/`. Il s'agit du service Windows et d'une réponse machine mTLS réelle.

## Corrections effectivement nécessaires

- Les erreurs WinVerifyTrust liées aux handles MSI ReadWrite/asynchrones ont été corrigées avant cette reprise ; les artefacts et le correctif `f67d9621` ont été réutilisés.
- Le handoff expiré séquence 6 a été vérifié historiquement, conservé en quarantaine et libéré sans exécution de l'ordre expiré. Le service a remonté `failed / 0.2.1` et reçu son accusé après renouvellement de la politique machine signée. Les tests locaux correspondants sont des doubles ; la quarantaine, le POST mTLS et l'accusé ont aussi été observés nativement.
- Wintun recréait un GUID aléatoire. Les règles ICMP du laboratoire restaient liées au GUID précédent, ce qui a été reproduit par des échecs après reconnexion. `L3ActiveAdapterIdentity` fournit maintenant un GUID stable par organisation/hub/profil à l'API Wintun existante. La portée des deux règles ICMP existantes est restée identique : même pair, mêmes IP, ICMP type 8 et profil Public. Une migration de leur liaison a été effectuée vers les GUID stables ; aucune protection Windows n'a été désactivée.
- Le candidat 0.2.5 a abaissé les versions de fichiers depuis `1.0.0.0` vers `0.2.5.0`. Le vrai journal MSI montre le refus de réinstaller des composants dont la keyfile avait une version supérieure ; MSI a rendu `0` mais les services manquaient. Aucun succès n'a été envoyé à ce stade. Une réparation explicite `/fa` a rétabli les services, avec profil inchangé ; le service n'a acquitté l'état réparé qu'après vérification indépendante. Le résultat historique `installed / 0.2.5` correspond donc à cette réparation, **pas à une qualification de la mise à jour automatique 0.2.5**. Le catalogue suivant révoque 0.2.5. Les fichiers de B 0.2.6 ont des versions croissantes `1.0.2.6` ; cette correction a été qualifiée par le cycle automatique final depuis A.

## Serveur et console

VM serveur autorisée : `c31f4734-7a60-4851-8925-a4c70175a0e1`, Windows Server 2025 Standard. Relais QUIC sur UDP 4433 ; distribution HTTPS/mTLS sur TCP 5443 ; administration locale sur 5090. Le service historique sur 5088 est distinct.

Le paquet de relais final a passé une installation, une désinstallation avec données conservées puis une réinstallation native à 17:13:30–53 UTC. Le service est revenu `Running / Auto`. Les certificats, les clés et les journaux ont été conservés ; l'ancienne pose est archivée dans la VM sous `C:\LAB_ONLY\KermariaVPN\V212ServerRecipe-ps51-fixed\program-before`.

Le paquet API/console final provient du commit propre `ef86e95ebf1f7d715871e9c17a5a5f90fd19ac7b`. Sa DLL SHA-256 est `132CD24DFAE6D4A21AD0AC5B9E674C573B37AD8757BAD2F710734DA818ABE7D1`, conforme à la DLL déployée. L'ancienne API est conservée dans le dossier de staging protégé. Les API `status`, `inventory` et `results` ont rendu 200 après remplacement. Après le reboot final à 18:02:43 UTC, l'API et le relais sont `Running / Auto`. La console et son JavaScript répondent 200 ; le JavaScript servi consulte les vraies API d'inventaire et de résultats. Computer Use n'a pas été relancé et aucun nouveau contrôle visuel n'est revendiqué.

La recette serveur a révélé et corrigé une lecture de tableau JSON incompatible avec Windows PowerShell 5.1. Le paquet corrigé a ensuite passé la recette native. Le simple exit 1 du passage de relais initial ne possède pas de journal causal retrouvé : il ne peut pas être attribué rétroactivement avec certitude à ce défaut. Les nouveaux journaux d'étapes sont conservés.

## Désinstallation et reprise

Le MSI final 0.2.6 a été désinstallé puis réinstallé sur C2, codes `0` et `0`. L'absence du produit et des deux services a été vérifiée entre les opérations ; le profil et la configuration updater ont gardé leurs empreintes. Cette recette est distincte du cycle automatique A→B.

Les scénarios d'échec sont conservés : handoff expiré avec reprise native, puis installation 0.2.5 malsaine, réparation contrôlée et retour au MSI A signé avant le cycle final. Aucune restauration de checkpoint n'a été utilisée.

## Limites avant premier déploiement réel

1. Le distributeur, l'administration, les outils de signature et les identités restent un environnement `LAB_ONLY`/candidat. Il faut établir la filière de confiance et de signature approuvée, les certificats de durée adaptée, leur rotation/révocation et le provisionnement de nouvelles machines. Les secrets et clés privées ne font pas partie des paquets publics.
2. Aucun listener CRL n'était présent sur 18080 au dernier relevé serveur. Les succès de chaîne des machines préparées ne qualifient pas une récupération fraîche de CRL sur une machine vierge. La publication durable des CRL et son démarrage après reboot restent à traiter avant production.
3. La politique machine signée RC2 expire au maximum après 15 minutes ; son renouvellement dans cette campagne est administratif. Le service reste en polling et refuse les consultations sans autorisation valide. Le renouvellement opérationnel et l'endpoint extérieur au laboratoire restent à qualifier avant exploitation continue.
4. Les codes MSI 3010/1641 sont conservés en `reboot_required` et ne provoquent pas de faux succès. Leur réconciliation native après reboot n'a pas été qualifiée ici : les installations retenues ont rendu 0. Une ambiguïté `launching` ou un échec non réconcilié reste soumis à revue.
5. L'installation API est encore bornée aux adresses et prévols V2-12 du laboratoire. Une installation produit générique sur site réel, avec authentification d'administration adaptée, reste une étape distincte.

## Conservation et périmètre

Tous les paquets, catalogues, MSI téléchargés, journaux et accusés de cette reprise restent conservés. Les preuves hors Git sont dans `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-12-active\evidence-reprise-20261108`. Les journaux exportés possèdent leurs manifestes SHA-256 et correspondent aux octets des originaux.

Computer Use est resté arrêté. Aucune suppression V2-11 refusée, aucun contournement par checkpoint, aucune mutation de SRV-25 original, de RDC-07 hors fichiers de travail, de SoftEther, d'OpenVPN ou de l'infrastructure de production n'a été exécuté. Le travail reste dans le worktree `codex/rc2-integration-20261107`, distinct du checkout principal.
## Clôture native après le dernier reboot

Le relevé `final-postboot-bidirectional-ping.json` constate le 8 novembre à 18:09:10 et 18:09:14 UTC un ping réussi par sens (codes 0/0). C2 conserve le GUID `{69C4BE25-AA41-6814-6126-C427EB10C4F6}` observé sous A avant la mise à jour et sous B avant reboot ; le pair conserve `{4D32184A-255C-ED24-118C-5A44BC6DEB86}`. Le contrôle local de B indique `Connected`. Aucune règle réseau n'a été retouchée entre la migration de liaison vers le GUID stable, le cycle direct A→B et ces contrôles après reboot. Cette clôture complète les acquis décrits plus haut.