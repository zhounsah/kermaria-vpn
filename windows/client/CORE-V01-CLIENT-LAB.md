# Client Core V0.1 — préparation LAB_ONLY

État : composants préparés, tunnel non qualifié. Deux clients utilisent le même paquet de composants ; chaque VM exige une identité, un binding et une politique distincts. Aucun secret, pilote, certificat, profil ou installateur n'est fourni. Ne pas copier ni installer avant le prévol et le GO de l'opérateur.

## Référence native du 4 novembre

Le manifeste `lab/evidence/phase10-realdata-trial/agent-publish-revoke-20261104/manifest.json` attribue les 192 fichiers de l'agent historique au commit `10fd4d89313f7df3f222deb941013385eedb4218`. Leur copie locale a été vérifiée : 192 fichiers et aucune différence de taille ou de SHA-256. L'EXE est `914E4D93B6BF7B3987BF3296C322CAEC9C86315ADCA5DAAE5A00430256E74175`, msquic `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61`. Vérifier séparément les fichiers réellement configurés dans chaque VM ; `--service-lab` seul ne prouve pas leur identité.

QUAL utilisait le SYS `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E`, build Release `572a00b`. C2 utilisait `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267`, build Release `70b1710`. La comparaison Git entre `572a00b` et la base actuelle ne montre pas de différence hors tests dans `windows/driver`. Les deux SYS sont distincts ; une identité source ne prouve pas une identité binaire. INF C2 `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1`, CAT signé test `E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B`. Leur vérification historique et l'acceptation sur C2 sont documentées dans `lab/evidence/phase10-realdata-trial/c2-signed-manual-20261104/`. La signature isolée du SYS est `NotSigned` ; l'acceptation et la confiance actuelles ne sont pas établies.

Ne pas interpréter le `return 0` de `KvpLinkOwnerTrialAdmit` comme une preuve que toute admission est bloquée : le chemin effectif utilise `KvpLinkOwnerTrialCommitPrepared` dans `ndis_skeleton.c`. Les écarts de l'agent depuis `10fd4d8` incluent contrôle de chaîne client et révocation, callback d'admission et modes de pilotage ; leur équivalence native n'est pas démontrée. Aucun correctif fonctionnel n'a été déduit de cette comparaison.

## Refaire les composants

Depuis un commit propre, avec .NET SDK 10.0.403 et dépendances accessibles :

```powershell
.\windows\client\Build-CoreV01Client-LAB.ps1 -OutputDirectory 'C:\LAB_ONLY\client-composants-nouveau'
```

Le script publie agent et CLI win-x64 autonomes, refuse une destination existante et les changements Git visibles sous client/driver, et enregistre commit, SDK, tailles et SHA-256. Il construit depuis le worktree, non depuis une archive Git ; contrôler aussi les fichiers ignorés et dépendances. Les versions de dépendances et outils peuvent changer les octets : ce n'est pas un build bit-à-bit garanti. Comparer les fichiers au manifeste et transmettre son empreinte par un canal indépendant : il n'est pas signé. Ne pas utiliser le manifeste seul comme preuve d'origine.

La CLI `Kermaria.PilotCli.Lab.exe` utilise `list`, `status`, `connect <profile-id>`, `disconnect <profile-id> <session-id>`. Elle écrit un témoin dans LocalAppData et exige le pipe pilote et un compte interactif autorisé. `accepted` signifie requête acceptée, pas connexion. Le mode historique `--service-lab` de la campagne démarrait une tentative avec `KVPN_LAB_SESSION_ENABLED=LAB_ONLY` et `KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY` ; il n'utilisait pas de manifeste machine. Il ne fournit pas à lui seul le pipe pilote. Le mode `--service-lab-pilot` actuel exige un manifeste machine v2 ; son absence explique son indisponibilité, pas nécessairement celle du mode historique.

Les anciens paramètres sont un modèle, pas un profil réutilisable tel quel : relire LUID, identité noyau, MAC, port, VLAN et endpoints sur chaque VM ; utiliser deux identités clients distinctes, empreintes de certificats mises à jour, CA et politique LAB_ONLY valides, CRL accessible et contrôlée, bindings conformes côté serveur. La politique du 4 novembre est expirée. L'agent actuel contrôle la chaîne client et la révocation en plus ; compatibilité avec la nouvelle PKI à établir. Aucune nouvelle identité ni politique n'a été provisionnée ici. Les paramètres ne contiennent ni clé privée ni mot de passe.

## Arrêt, révocation et retour — procédure à exécuter seulement après GO

1. Relever avant action les UUID des deux VM, chemins et empreintes EXE/SYS/INF/CAT, comptes et SID de service, paramètres SCM sans secrets, identité PnP, interface, adresses, routes et règles propres à la campagne, état serveur/CRL et checkpoint exploitable. Préparer un retour propre à chaque cible et conserver les preuves.
2. Pour une session pilotée, demander `disconnect` avec le profil et l'identifiant de session exacts, puis interroger `status`. Observer la fin des pompes et `final_revoke_acknowledged` ; ensuite seulement demander l'arrêt SCM du service explicitement identifié. En mode historique, arrêt SCM contrôlé et mêmes preuves. `Stopped` seul ne prouve pas le drainage NBL ; ne pas relancer si révocation ou ownership incertains, conserver `Quarantine` et journaux.
3. Confirmer lien `Disconnected`, absence de session serveur et fermeture des sockets de campagne. Révoquer l'identité côté autorité de laboratoire selon la politique autorisée, publier une CRL valide et vérifier sa consommation ; observer l'échec de réadmission avant de conclure à la révocation. Une opération CRL non observée reste non prouvée.
4. Retirer uniquement les adresses, règles et configuration identifiées comme créées par cette campagne, restaurer les paramètres SCM sauvegardés, comparer l'état réseau et les autres cartes au prévol. Ne pas retirer le pilote ou le paquet Driver Store ; ne pas supprimer une identité ou un certificat sans attribution et vérification d'absence d'usage. En cas de doute, arrêter et préserver les preuves ; retour par checkpoint uniquement selon plan approuvé.

La campagne native a vu `early_revoke_failure` code 170 puis `final_revoke_acknowledged`. Elle n'a pas établi les callbacks Pause/Halt ni le drainage de tous les NBL. La nouvelle publication et les essais locaux ne constituent pas une nouvelle preuve native.
