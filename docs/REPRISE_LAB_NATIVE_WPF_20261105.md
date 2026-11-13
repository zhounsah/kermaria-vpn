# Laboratoire natif WPF neuf — 5 novembre 2026

## Verdict

**GO fonctionnel non obtenu.** Un nouvel invité Windows DEV isolé a été créé, son retour arrière testé, puis l'agent corrigé `8e3fa15` installé et démarré sous le vrai SCM. Le nouveau WPF a été lancé dans la session graphique de cet invité et capturé en état `Service indisponible`. Aucun profil valide, admission QUIC/mTLS, miniport chargé, état `Connected`, session Web Admin ou révocation de cette campagne n'est prouvé. L'ancienne VM C2 et sa quarantaine n'ont pas été modifiées. La phase 10E reste suspendue.

Le premier prérequis manquant pour une admission est une **voie d'émission PKI et de signature de politique LAB_ONLY autorisée par les contrôles d'exécution**. La procédure CA précédente a été refusée avant exécution ; elle n'a été ni réessayée, ni reformulée, ni transférée vers un autre canal. Les anciens certificats et politiques sont expirés. Pour le parcours complet, il manque également un paquet miniport chargeable en conservant Secure Boot ; le CAT disponible est signé pour essai et le miniport n'a pas été installé.

## Point de départ et préservation de C2

Branche `lab/p10-realdata-trial-01`, HEAD initial `93f0d48`, dépôt initial propre. `AGENTS.md`, les reprises [C2](REPRISE_C2_APRES_8E3FA15_20261105.md) et [WPF/Web](REPRISE_NATIVE_WPF_WEB_20261105.md), ainsi que [l'état](ETAT_IMPLEMENTATION.md) ont été lus avant intervention. L'analyse indépendante de l'incident C2 confirme `Quarantine/revoke_unconfirmed` et miniport `Disconnected`. La séquence journalisée du 4 novembre (`connect` accepté 18:46:43 UTC, `disconnect` accepté 18:46:47, puis `revoke_unconfirmed` à 18:46:51) et l'absence de nouvelle session relais après 18:41:10 sont cohérentes avec le défaut du contrôleur antérieur aux commits `2a61770` et `7d54456` : une annulation avant activation du bail pouvait être classée comme révocation non confirmée. Elles ne permettent pas de départager avec certitude un échec KVX1/IOCTL, un drainage incomplet ou un état noyau conservé : ni diagnostic typé de l'ancien binaire ni relevé contemporain du propriétaire noyau ne sont disponibles. Aucun retour forcé à `Disconnected`, remplacement de binaire, restauration de checkpoint ou effacement des preuves sur C2 n'a été effectué. Le correctif n'est donc toujours pas qualifié **sur C2**, mais l'agent corrigé a été démarré sous SCM sur le nouvel invité.

## VM neuve, isolation et retour arrière

L'hôte DEV `KERMARIA-SRV-01.home.bzh` a fourni une nouvelle VM, créée à partir de l'ISO Windows 11 Pro vérifiée SHA-256 `2F11A0D7698209DB2D3D78C66DF53FE571433B5E7604E02578F103E772A378D3`. La [création](../lab/evidence/native-wpf-web-20261105/create-native-vm.ps1), l'[identité](../lab/evidence/native-wpf-web-20261105/vm-created.json) et le [prévol invité](../lab/evidence/native-wpf-web-20261105/vm-baseline.json) documentent :

| Élément | Observation |
| --- | --- |
| VM / invité | `KVP-P10-WPF-NATIVE-20261105` / `KVP-P10-WPF-05` |
| VM ID | `f3449f28-bf6d-44e1-9041-d376dcfae087` |
| Ressources | 4 vCPU, mémoire dynamique 2 Go au démarrage et minimum, 4 Go maximum |
| Protections | Génération 2, Secure Boot actif, vTPM actif |
| Réseau initial | Aucune carte, aucune route, aucun service ou périphérique VPN |
| Réseau de test ensuite | Une carte sur `vSwitch-KVP-P10-B`, type Hyper-V `Private`, switch ID `f0e42b40-096d-4807-aa63-e3dc077f5a96` ; `198.18.20.4/24`, ni passerelle, ni DNS, ni forwarding |

Le checkpoint Standard `KVP-WPF-NATIVE-BASELINE-20261105`, ID `0dbee468-ef77-4e2b-9210-efe0ba65513b`, a été pris VM arrêtée avant tout déploiement. La [restauration](../lab/evidence/native-wpf-web-20261105/vm-restore.json) a été réellement exercée sur **cette** VM : un fichier témoin ajouté après checkpoint a disparu ; Secure Boot, vTPM, zéro carte et zéro service VPN ont été revérifiés [après restauration](../lab/evidence/native-wpf-web-20261105/vm-restore-verified.json). La carte privée a ensuite été ajoutée et son adressage enregistré dans [vm-attach.json](../lab/evidence/native-wpf-web-20261105/vm-attach.json) et [network-private.json](../lab/evidence/native-wpf-web-20261105/network-private.json). Aucune carte physique, route de production, GPO, AD, SoftEther ou configuration globale du réseau Hyper-V n'a été changée.

**Retour arrière reproductible :** arrêter uniquement la VM ID ci-dessus, restaurer uniquement ce checkpoint ID, redémarrer la même VM et contrôler l'identité invitée, l'absence de fichier témoin, l'absence de carte/service VPN, Secure Boot et vTPM. Cette procédure remet la VM au point antérieur à l'agent, au WPF et à la carte privée ; elle n'a pas été rejouée après leur installation afin de conserver l'état de qualification actuel. Le checkpoint n'est pas une sauvegarde de C2 ou du relais.

## Paquets et exécution native obtenue

L'archive agent `agent-8e3fa15-win-x64.zip` de RDC-07 a été vérifiée SHA-256 `83C4D1C11330FA32D529357A59AE2DBD40BF256833B959D420825409BBD09B19`, puis ses **194 fichiers** contrôlés contre taille et SHA-256 du manifeste public avant et après transfert. L'archive WPF `wpf-8e3fa15-win-x64.zip`, SHA-256 `37EF680587B96A495549BC94853DCE5C6446E057CEE47BECADCE1F8E041F56B2`, a subi le même contrôle pour **473 fichiers**. Le [script de transfert](../lab/evidence/native-wpf-web-20261105/Stage-VerifiedArchive.ps1) et les résultats [agent](../lab/evidence/native-wpf-web-20261105/stage-agent.json) et [WPF](../lab/evidence/native-wpf-web-20261105/stage-wpf.json) sont conservés. Aucune clé privée ni secret n'est dans ces archives de preuves.

Le service `KermariaVpnLabAgent` corrigé est **Running** sous `LocalSystem` et SCM sur le nouvel invité, PID 1520 au contrôle, EXE SHA-256 `26EF09F74F51EDA12D219D870AAE9A42484A474CAE5B80DB223A01E0F0028464` ; voir [service-scm.json](../lab/evidence/native-wpf-web-20261105/service-scm.json). L'EXE WPF est présent, SHA-256 `A599AB02B0B423C494D556B79269E73F68D85B287695A227DF9112314196B90C`. Le [contrôle final](../lab/evidence/native-wpf-web-20261105/current-state.json) confirme VM Running, un seul switch `Private`, IP privée, aucune route par défaut et **zéro miniport Kermaria**. `Running` prouve seulement le démarrage du service, pas une session VPN.

Les quatre fichiers publics du paquet DATA_TRIAL (INF, SYS, CAT, certificat public) ont été vérifiés et déposés sans installation ; empreintes dans [ndis-staged-complete.json](../lab/evidence/native-wpf-web-20261105/ndis-staged-complete.json). Secure Boot reste actif. Aucune importation de racine de test, désactivation de protection, pose PnP ou charge noyau n'a été réalisée.

La [capture réelle VMConnect](../lab/evidence/native-wpf-web-20261105/vmconnect-login-real.jpg) identifie le nouvel invité et montre l'écran de connexion. L'activation de la bonne fenêtre a résolu la capture blanche pour **cette VM** ; elle ne qualifie pas le problème de fenêtre blanche C2. Après achèvement des choix OOBE, `KvpNativeAdmin` a ouvert une session graphique. Le premier lancement WPF a révélé que le dossier de transit n'accordait pas la lecture au jeton standard ; une ACL `ReadAndExecute` a été ajoutée uniquement pour ce SID et [contrôlée](../lab/evidence/native-wpf-web-20261105/wpf-acl.json), sans toucher aux fichiers ou à leurs empreintes. Le WPF est alors apparu sous PID 3796, session 1. Sa [capture réelle](../lab/evidence/native-wpf-web-20261105/wpf-service-unavailable-real.jpg) affiche `Service indisponible`, aucun profil et `Connecter` inactif. Le [contrôle indépendant](../lab/evidence/native-wpf-web-20261105/wpf-native-runtime.json) voit toujours le service SCM Running PID 1520, mais seulement le pipe `KermariaVpnLabServiceReadOnlyV1`. Le service a été lancé avec `--service-lab` ; le code n'ouvre `KermariaVpnLabPilotV1` qu'en mode pilote avec manifeste machine version 2, certificats publics et profil valides. Ce manifeste n'existe pas sur cette VM. Ce comportement explique l'indisponibilité WPF observée ; `Running` ne suffit pas à qualifier le mode pilotable. Aucune capture WPF `Connected` ou Web Admin de session active n'existe.

## Matrice de recette demandée

| Étape | Résultat de cette campagne |
| --- | --- |
| Profil autorisé, certificat valide | **Non obtenu** : ancienne PKI et politiques expirées, nouvelle émission bloquée par le contrôle d'exécution. |
| Connexion par le WPF intégré | Application lancée et capturée en session 1, mais `Connecter` inactif car le service n'expose pas le pipe pilote sans manifeste valide. Aucun clic de connexion. |
| Admission QUIC/mTLS serveur | **Non testée** sans identité et politique valides ; aucune admission revendiquée. |
| Miniport NDIS actif et session | **Non obtenu** ; paquet vérifié et déposé seulement, zéro miniport PnP. |
| `Connected` vérifié par le service | **Non obtenu**. |
| Session correspondante Web Admin | **Non obtenue** ; aucune corrélation inventée. |
| Déconnexion WPF | **Non testée**. |
| Révocation, libération, `Disconnected` | **Non testées** sur la nouvelle VM ; aucun bail n'a été activé. |

Les tests du code WPF, de l'API et du Web Admin réalisés pendant cette reprise ont réussi sur leur environnement de build (Web : 15/15). Ils ne constituent pas une preuve native du parcours. La corrélation future devra conserver explicitement le lien entre l'identifiant local de session WPF et la génération de session QUIC du relais : ces valeurs ne doivent pas être supposées égales. Le serveur Rust n'a pas été qualifié par un nouveau test natif ici ; son banc sur RDC-07 manque de `dlltool.exe`.

## Protection des secrets et blocages

Un mot de passe aléatoire du compte local jetable a été conservé hors Git dans un fichier DPAPI du profil de l'orchestrateur. La procédure de création a laissé une copie en clair dans `C:\Windows\Panther\unattend.xml` **sur la nouvelle VM et dans son checkpoint**. Le contrôle automatique a refusé, avant lancement du processus, la suppression ciblée de ce fichier ; le refus n'a pas été contourné. La VM et le checkpoint doivent donc être traités comme contenant un secret tant qu'une voie de remédiation autorisée n'a pas été validée. Aucun contenu de ce fichier ni mot de passe n'est rapporté. Le presse-papiers utilisé pour la connexion graphique a été vidé ensuite. Cette limite est une raison supplémentaire de ne pas exposer ou réutiliser l'invité au-delà du laboratoire privé.

La procédure CA précédemment refusée demeure le premier blocage de la recette QUIC/mTLS. Le chargeur Windows et Secure Boot constituent un blocage distinct pour ce paquet DATA_TRIAL signé pour essai. Ni la carte blanche DEV ni un build réussi ne valent autorisation de contourner les refus d'exécution ou de désactiver les protections Windows. Aucun essai 10E, réinstallation destructive, simulation d'état ou modification de production n'a eu lieu.

## Séquence restante avant GO

1. Obtenir une méthode **effectivement autorisée** de création de certificats clients/serveur, CRL et politiques Ed25519 fraîches, avec clés hors Git ; contrôler chaîne, révocation, machine, organisation et hub sur le seul réseau privé.
2. Fournir un miniport installable et chargeable sous les protections retenues, avec manifeste et empreintes exacts ; vérifier PnP, état NDIS, version et retour arrière sur la nouvelle VM avant un bail.
3. Alimenter le mode pilote SCM avec un manifeste machine version 2 vérifié, des certificats valides et un profil autorisé ; vérifier que le WPF déjà ouvert reçoit `list` et `status`, puis capturer `Disconnected → Connecting → Connected → Disconnecting → Disconnected` avec horodatages.
4. Corréler les événements SCM, pilote, relais QUIC et Web Admin par identifiants et certificats, puis vérifier fermeture de session, disparition Web Admin et libération des ressources. Conserver les traces indépendantes et les captures réelles.

Ce rapport ne transforme pas les campagnes historiques QUAL/C2 en preuve de ce nouveau parcours utilisateur.
