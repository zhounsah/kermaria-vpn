# Qualification WPF post-commit sur C2 — LAB_ONLY

Le 5 novembre 2026, le paquet fourni `package-1c75516` a été transféré et lancé sous `KvpC2Admin` sur C2. WPF lit et affiche le profil de laboratoire expiré et l'état **Quarantaine — revoke_unconfirmed**. Ces vues prouvent la présentation des réponses reçues par le client de son service ; elles ne constituent ni une preuve de session VPN connectée ni une capture brute des réponses IPC. La cause de la révocation non confirmée reste inconnue. Aucun clic Connecter ou Déconnecter.

## Provenance et empreintes

- Source du paquet fournie : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\wpf-ux-native-20261105\package-1c75516`. HEAD observé : `1c75516d46bd0ddda5e2c863106b641eafbc31e2`. Ce paquet a été publié avant cette passe ; aucune nouvelle compilation ni publication ici.
- SHA-256 de `Kermaria.Client.exe` : `7D3A1083AA2932BA6A3A0A2AF6FBB0B8AE60981D10BA13099F95CBF2EC65A37D`. SHA-256 de `Kermaria.Client.dll` : `E565F5BFF8A8A2133C1C5798BA3CFAFF88B913AD953F492A674EFC6E3F67E588`. Les deux correspondent aux valeurs calculées par l'orchestrateur sur la publication locale.
- Archive locale de transfert `wpf-1c75516-20261105.zip`, 76 164 603 octets, SHA-256 `6CEC086B92A685C7A98FB3067551AF91A1E1039FB203C7BCDBEC49DC2099CE1C`. Tous les fichiers de la publication ont été hachés avant et après création de l'archive ; 473 entrées dans [package-1c75516-manifest.json](package-1c75516-manifest.json). Le commit de la version informative est visible sur C2, sans que cela remplace une preuve complète de reproductibilité du build.

## Prévol, fermeture, transfert et lancement

À 00:15:58 UTC le 5 novembre, contrôle PowerShell distant de la VM ID `69cc8775-23ae-4651-90e7-1804cf8ad68b`, Running, nom attendu et carte reliée au switch Private ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`. C2 : service `KermariaVpnLabAgent` Running sous LocalSystem PID 4320 ; miniport `Ethernet 2` IfIndex 4 Disconnected ; `KvpC2Admin` console active session 1, SID inscrit dans `c2-lab`. Le seul processus WPF était le PID 2568, chemin du paquet `0100`, propriétaire `KvpC2Admin` ; nouveau dossier et tâche absents. [final-preflight.json](final-preflight.json).

Dans la console VMConnect existante, la fenêtre WPF identifiée a reçu Alt+F4, puis « Oui » à sa demande de fermeture. À 00:17:44 UTC le PID 2568 et les processus WPF étaient absents, service PID 4320 toujours Running et miniport Disconnected : [old-wpf-closed.json](old-wpf-closed.json). Aucun arrêt forcé.

[Stage-Wpf1c75516.ps1](Stage-Wpf1c75516.ps1), adapté du lanceur de transfert précédent et exécuté une fois avec code 0, a revalidé VM/switch/service/miniport/SID et l'absence du répertoire `C:\LAB_ONLY\KVP-WPF-1c75516-20261105`. Il a créé ce dossier à ACL protégée : contrôle total SYSTEM/Administrators et lecture/exécution pour le SID individuel de `KvpC2Admin`. L'archive a été envoyée en blocs de 3 Mio par PowerShell distant et PowerShell Direct, sans staging fichier sur l'hôte. Le SHA-256 de l'archive, puis la taille et le SHA-256 des **473 fichiers extraits**, ont été vérifiés sur C2 : [stage-1c75516-result.json](stage-1c75516-result.json). Ancien paquet conservé.

[Launch-Wpf1c75516.ps1](Launch-Wpf1c75516.ps1), exécuté une fois avec code 0, a utilisé la garde corrigée : zéro déclencheur non nul, action unique, compte/SID, Interactive/Limited, empreintes, VM/switch et état service/miniport contrôlés avant démarrage. À 00:19:07 UTC le nouveau processus `Kermaria.Client.exe` était PID **7804**, session **1**, propriétaire `KvpC2Admin`, chemin et empreintes attendus : [launch-1c75516-result.json](launch-1c75516-result.json). La tâche manuelle n'avait aucun déclencheur.

## Captures C2

Captures issues de la fenêtre VMConnect C2 existante via Computer Use, fenêtre WPF maximisée dans l'invité ; aucune donnée mock. Les captures sont des vues de console, pas des réponses IPC brutes. Le viewport invité est limité en hauteur et l'affichage défile si nécessaire.

- [Vue d'ensemble : Quarantaine et revoke_unconfirmed](c2-1c75516-overview.jpg) — SHA-256 `8915CF5302DEEF751013EDDC48B60F7AE61FF8CBFD349CDAD7D8388C3E9CD1CB`.
- [Profils VPN : C2 — laboratoire expiré](c2-1c75516-profils.jpg) — SHA-256 `EBB9672072AF0409AF8E7351D9B912790BD9664AC6611BE95A925261D2566954`.
- [À propos : version informative 1c75516](c2-1c75516-apropos.jpg) — SHA-256 `10F1FE6B04215E08FE4626C4835A9C9769409EC3DFC50BE754EF8B94FA54D2E3`. La page indique les versions service/pilote non disponibles via l'IPC MVP.

## État final

Après vérification de l'identité de la tâche, de l'action et du processus, seule la tâche `KVP-WPF-1c75516-20261105` a été désenregistrée. À 00:21:01 UTC son absence était confirmée ; WPF PID 7804 demeurait ouvert en session 1, service toujours Running PID 4320, miniport Disconnected et paquet présent : [cleanup-1c75516.json](cleanup-1c75516.json). L'interface a été laissée ouverte sur Vue d'ensemble.

Aucune modification du code UI, du service, du pilote, de la CA, du relais, de la production ou de la configuration globale de l'hyperviseur. Aucun essai VPN, aucun commit réalisé par cette passe. Une modification concurrente de `docs/ETAT_IMPLEMENTATION.md` est apparue dans le worktree ; elle n'a pas été touchée. Le répertoire `0100` et le nouveau répertoire restent sur C2. L'archive locale du paquet pré-commit créée avant l'instruction d'attente n'a pas été transférée.
