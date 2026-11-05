# Reprise C2 après `8e3fa15` — 5 novembre 2026

## Résultat

**Cycle WPF/QUIC/Web Admin demandé : non obtenu.** Le nouveau WPF a été publié, transféré et lancé sur la VM DEV C2, mais le service déployé reste l'ancien binaire en `Quarantine/revoke_unconfirmed`. Le miniport demeure `Disconnected`. Les certificats VPN et la politique du relais sont expirés ; QUIC et CRL ne sont pas en écoute. Aucun clic Connecter, aucune admission, aucun `Connected`, aucune révocation nouvelle et aucune session Web Admin corrélée ne sont revendiqués. Phase 10E suspendue.

## Point de départ et diagnostic conservé

Branche `lab/p10-realdata-trial-01`, HEAD initial `8e3fa152e9e1dfdd3eb0421116e881b15a2c4b8b`, dépôt propre. Le [diagnostic précédent](REPRISE_NATIVE_WPF_WEB_20261105.md) établit la séquence SCM/IPC et le défaut du code antérieur à `2a61770` et `7d54456` : une annulation avant bail peut être classée `revoke_unconfirmed`. Il ne prouve pas que l'ancien propriétaire noyau a été drainé. La quarantaine n'a donc pas été effacée, et l'agent corrigé n'a pas été installé. Le checkpoint C2 `c64ff38c-d29f-41be-8496-582400930922` a été inventorié, sans restauration vérifiée de l'état actuel ; ce n'est pas un retour arrière démontré pour un remplacement du service.

Lecture native C2 : VM `KVP-P10D-C2-DISPOSABLE-20261104`, ID `69cc8775-23ae-4651-90e7-1804cf8ad68b`, Running ; seul switch Hyper-V `Private` ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`. Invité `KVP-P10D-C2`, agent `KermariaVpnLabAgent` Running sous LocalSystem PID 4320, EXE SHA-256 `BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0`. Miniport `Ethernet 2`, IfIndex 4, MAC `BA-E8-34-21-9C-57`, `Disconnected`, sans route par défaut ni forwarding. L'ancien WPF était PID 7804 dans la session interactive 1.

## Paquets vérifiés

- Agent autonome préparé hors C2 : `agent-8e3fa15-win-x64.zip`, 36 104 720 octets, SHA-256 `83C4D1C11330FA32D529357A59AE2DBD40BF256833B959D420825409BBD09B19`. Manifeste public `LAB_ONLY` associé à `8e3fa15`, 194 entrées. Toutes les entrées de l'archive ont été contrôlées en mémoire contre leur taille et leur SHA-256, avec chemins sûrs et sans doublon. EXE SHA-256 `26EF09F74F51EDA12D219D870AAE9A42484A474CAE5B80DB223A01E0F0028464`. **Non installé** ; ancien paquet conservé.
- WPF publié localement en Release autonome `win-x64` depuis `8e3fa15`, version informative `1.0.0+8e3fa152e9e1dfdd3eb0421116e881b15a2c4b8b`. Archive `wpf-8e3fa15-win-x64.zip`, 76 164 611 octets, SHA-256 `37EF680587B96A495549BC94853DCE5C6446E057CEE47BECADCE1F8E041F56B2`. Les 473 fichiers ont été vérifiés contre le manifeste avant transfert et de nouveau sur C2. EXE SHA-256 `A599AB02B0B423C494D556B79269E73F68D85B287695A227DF9112314196B90C`, DLL SHA-256 `A19F8842FF1276D2186A2DDEC604691E94C5F9A15EF6882553E673831895585D`.

## Déploiement WPF borné sur C2

[Script de transfert](../lab/evidence/wpf-reprise-20261105/Stage-Wpf8e3fa15.ps1) : contrôles VM/switch/agent/miniport/SID, création du seul dossier `C:\LAB_ONLY\KVP-WPF-8e3fa15-20261105` avec ACL SYSTEM/Administrators et lecture/exécution pour `KvpC2Admin`. Envoi en blocs et vérification SHA-256 de l'archive puis des 473 fichiers extraits, code 0 à **09:05:04 UTC**. [Résultat natif](../lab/evidence/wpf-reprise-20261105/stage-8e3fa15-result.json). L'ancien dossier WPF reste présent.

[Script de lancement](../lab/evidence/wpf-reprise-20261105/Launch-Wpf8e3fa15.ps1) : prévol de l'ancien PID 7804, du nouveau paquet et de l'isolation, fermeture de ce seul ancien processus, création d'une tâche manuelle sans déclencheur sous le SID autorisé. Code 0 à **09:06:42 UTC** : nouveau processus PID **2856**, session **1**, propriétaire `KvpC2Admin`, chemin et empreintes attendus ; service PID 4320 et miniport `Disconnected`. [Résultat natif](../lab/evidence/wpf-reprise-20261105/launch-8e3fa15-result.json). À **09:08:09 UTC**, seule la tâche manuelle a été retirée après vérification de son action et du processus ; WPF PID 2856 demeurait ouvert, service Running, miniport `Disconnected` : [état final](../lab/evidence/wpf-reprise-20261105/cleanup-8e3fa15.json).

La fenêtre VMConnect C2 identifiée par son titre était blanche lors de deux captures par Computer Use. Aucune capture WPF de ce paquet ne peut donc être retenue comme preuve d'état affiché ; les anciennes captures concernent `1c75516`. Aucune capture `Connected`/`Disconnected` ni vue Web Admin corrélée n'existe pour cette passe.

## Vérifications de code et limites

- `dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj --configuration Release -warnaserror` : réussi, zéro avertissement.
- Suite complète `Kermaria.Client.Tests` : réussie au second lancement séquentiel. Un premier lancement parallèle au build avait échoué sur un verrou CS2012, sans échec de test fonctionnel.
- `npm run build` et `npm test` dans `server/web` : réussis, 15/15 tests.

Ces résultats sont **locaux**. Ils ne prouvent ni connexion QUIC, ni routes/DNS, ni révocation noyau, ni correspondance Web Admin. La procédure CA antérieurement refusée par le contrôle d'exécution n'a pas été réessayée ni transférée à un autre canal. Sans matériel PKI/politique valide issu d'une voie autorisée, preuve de libération de l'ancien bail et retour arrière vérifié, le service ne peut pas être remplacé sans risquer de masquer la quarantaine historique. Aucun listener sur réseau physique, aucune modification HOME.BZH, aucune opération sur QUAL, aucun essai 10E.

## Jalons pour lever le NO-GO

1. Obtenir une voie d'exécution autorisée pour émettre la PKI et la politique LAB_ONLY, sans reprendre la procédure refusée ; contrôler chaîne, identités, échéances et secrets hors Git.
2. Prouver l'état/rundown noyau de la session historique C2 et un retour arrière actuel, puis déployer l'agent corrigé avec ses empreintes exactes et valider la transition d'état.
3. Sur le relais privé, vérifier CRL, mTLS, politique, admissions et listeners avant toute tentative de connexion.
4. Capturer dans le nouveau WPF et indépendamment dans SCM/miniport/relais/Web Admin le même identifiant de session de Connecter jusqu'à révocation et `Disconnected`.
