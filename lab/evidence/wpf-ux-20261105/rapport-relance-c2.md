# Relance WPF C2 — 5 novembre 2026, LAB_ONLY

## Résultat observé

**Lancement natif et lectures IPC via WPF réussis ; état de session Quarantine, connexion interdite.** La vue WPF montre « Quarantaine » et le code `revoke_unconfirmed` ; la vue « Profils VPN » affiche « C2 — laboratoire » en état « Expiré ». Les informations affichées sont issues des réponses du service au chemin `list/status` du client, pas d'une connexion VPN. La révocation non confirmée concerne l'état rapporté par le service ; sa cause et sa chronologie ne sont pas établies par cette passe. Le miniport reste Disconnected, ce qui ne signifie pas que le service est lui-même dans l'état Disconnected.

La sélection `C2 — laboratoire` est cohérente avec l'unique profil `c2-lab` vérifié dans le fichier machine au prévol. La capture ne montre pas son identifiant IPC brut. Aucun dump des réponses IPC n'a été capturé : la preuve de `list/status` est visuelle et s'appuie aussi sur le contrat du client, qui exige deux réponses `accepted`, contrôle l'identité SCM du serveur de pipe, puis remplit les profils et l'état. Les fichiers sources WPF courants ont pu évoluer après la compilation ; l'utilisateur indique qu'A a corrigé cinq vues après le paquet `0100`. Cette qualification concerne donc exclusivement les octets `0100`, et ne valide pas la version de style ultérieure.

## Instrumentation et preuve de lancement

Correction dans [Launch-WpfC2.ps1](Launch-WpfC2.ps1) : seuls les déclencheurs non nuls sont comptés ; avant `Start-ScheduledTask`, un objet `BeforeStart` relève VM/switch, action, arguments, répertoire, SID principal et SID autorisé, type d'ouverture, niveau, empreintes, service et miniport. Les valeurs sont contrôlées avant démarrage. Le script avait échoué lors de la passe précédente : voir [rapport-native.md](rapport-native.md) pour cette chronologie ; le fichier script est maintenant la version corrigée.

Exécution unique du script corrigé, code 0 : [launch-result.json](launch-result.json).

- À 00:06:13 UTC le 5 novembre : VM `KVP-P10D-C2-DISPOSABLE-20261104`, ID `69cc8775-23ae-4651-90e7-1804cf8ad68b`, Running ; switch `f0e42b40-096d-4807-aa63-e3dc077f5a96`, Private, carte attendue. Invité `KVP-P10D-C2`.
- Tâche `KVP-WPF-UX-20261105-0100` : Ready avant lancement, zéro déclencheur non nul, une action vers le nouvel exe, aucun argument, répertoire de travail attendu ; `KvpC2Admin`, SID correspondant au SID autorisé, `Interactive`, `Limited`.
- Exe SHA-256 `AB20E8ACAF152BCE48E8B36EF4F5B24DE5CFB3EDFD21269FE6191AED170528FA` ; DLL SHA-256 `1662981CA8702D4B761E8B8BFC70C8BB909F63393EA745D5A6495D58CD20797C`. Le manifeste des 473 fichiers précédemment vérifiés figure dans [package-manifest.json](package-manifest.json). Les 473 fichiers n'ont pas été rehachés dans cette passe.
- Service `KermariaVpnLabAgent` Running sous LocalSystem, PID 4320 ; un miniport Kermaria Disconnected.
- À 00:06:19 UTC : WPF PID 2568, session 1, propriétaire `KvpC2Admin`, chemin et hashes attendus ; tâche Running. Aucun bouton Connecter ou Déconnecter actionné.

## Captures et lecture IPC

- [Vue d'ensemble : quarantaine et `revoke_unconfirmed`](c2-wpf-quarantaine.jpg). La vue montre aussi le profil avec `expired`, sans session active affichée.
- [Profils autorisés : C2 — laboratoire expiré](c2-wpf-profils.jpg). La page a été ouverte par navigation sur « Profils VPN », sans action réseau.
- Captures effectuées sur la fenêtre VMConnect C2 existante via Computer Use. La capture est une preuve du rendu dans la console, pas une capture brute de réponse IPC.
- Une tentative de miniature Hyper-V a retourné des données quasi entièrement nulles ; elle n'a pas été retenue comme preuve de l'interface.

## État final et nettoyage

À 00:10:28 UTC, après contrôle de la VM, du switch, de l'action, du principal, de l'absence de déclencheur et de l'identité du PID 2568, la seule tâche créée `KVP-WPF-UX-20261105-0100` a été supprimée via `Unregister-ScheduledTask`. Son absence est vérifiée dans [task-cleanup-after-launch.json](task-cleanup-after-launch.json). Le processus WPF PID 2568 reste ouvert en session 1 ; le paquet reste sur C2 pour inspection. Le service est toujours Running sous LocalSystem PID 4320 et le miniport Disconnected. La suppression de la tâche ne retire pas la quarantaine et n'a pas redémarré le service.

Aucun remplacement de paquet, service ou pilote, aucune action CA ou connexion VPN, aucune mutation de production ou d'hyperviseur global et aucun commit. La PKI expirée, le relais et la politique demeurent hors du périmètre de cette passe ; l'état `revoke_unconfirmed` doit être investigué séparément avant toute tentative de reconnexion.
