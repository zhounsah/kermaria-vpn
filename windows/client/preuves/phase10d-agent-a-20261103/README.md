# Phase 10D — audit service, paquet et SCM

Contrôles locaux du 3 novembre 2026 vers 20:08–20:10 heure de Paris.
Branche `codex/p10d-agent-a-20261103`, base propre `b6e3ed45b4e33a339567405ba0a87ca081f5b0db`.
Périmètre : source du script, son test et ce dossier de preuves. Aucune action sur la VM.

## Paquet et source

- Archive hors dépôt `p10d-service-signed-release-20261103/service-fixed-10d.zip` : SHA-256 `E87BED0ABDD2BF4D6596DC64C72BA344732AD8F7FE8C935DC8C59E2EA3E5D676`. La DLL contenue a pour SHA-256 `D8FF31FDEB6E220BCD8D064E0CFEC12942950D94DBC9FA0372CB7BE8C9764575`.
- Script signé hors dépôt : SHA-256 `22D8D9E440A33AB274309A24F74A63979F6222A2CC0B79706BCF71FA902C6324`, signature localement `Valid`, certificat `77931DA59EA5084AA8538C084B816C2CBFEEA034`. Avant modification, son corps était identique au script de la base. Le script modifié a pour SHA-256 `82A82B8B83CC1FE9F3F7D155ADDB800D888643F456A61A6111FBFCEC16E97E83` : la signature existante ne couvre pas cette version. Aucune signature n'a été produite.
- SDK .NET `10.0.403` : `dotnet publish windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -r win-x64 --self-contained true --artifacts-path <temp> -o <publish>` : code 0. Runtime inclus `Microsoft.NETCore.App 10.0.14`. `msquic.dll` publié : SHA-256 `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61`, signature Microsoft localement valide. Les dossiers locaux `publish/` et `artifacts/` restent présents : leur nettoyage ciblé a été refusé par le contrôle automatique avec « blocked by policy » ; aucune autre tentative n'a été faite. Ils ne sont pas inclus dans le commit.
- Comparaison SHA-256 des 192 fichiers : 190 identiques, DLL et PDB de l'agent différentes, aucun fichier manquant ; détails dans `comparison.json`. DLL recompilée `791FE22A5C476F6542ACA4C6B29436BE5956CFB1CA893F35E72B9350757CCBBF`. Les sources agent de la base n'ont pas été modifiées ici ; l'identité des binaires de l'archive avec ces sources n'est pas démontrée par cette comparaison. La cause des deux différences n'a pas été déterminée. La validation de l'empreinte d'une archive ne prouve pas sa provenance source.

## SID et contrôle d'accès

`sc.exe showsid KermariaVpnLabAgent` calcule localement `S-1-5-80-2852719337-3089459185-2470710628-3527147677-3026622714`, identique aux sous-autorités codées dans `kvp_service_auth_lab.c`. La commande ne prouve pas que le SID figure dans le jeton du service de la VM.

En source, l'objet de contrôle utilise la DACL système (`SDDL_DEVOBJ_SYS_ALL`) ; un contrôle distinct `SeAccessCheck` sur le SID du service est appelé au CREATE et sur les IOCTL concernés. L'identité du thread et du processus est aussi vérifiée. L'accès effectif de ce paquet en contexte SCM et la DACL effective de la VM ne sont pas mesurés ici ; le refus administrateur précédent reste une observation distincte.

Défaut corrigé : après échec de `sc sidtype`, un service créé pouvait encore être lancé via l'action `Start`. Le script exige maintenant `ServiceSidType=1` après configuration et avant `Start` ; lecture absente ou erreur : refus. Les tests exécutent la fonction avec registre simulé (valeurs 0, 1, 3 et absence), puis vérifient l'ordre de la garde dans la branche `Start`. Aucun SCM réel n'est exécuté. Cette vérification de configuration ne remplace pas l'examen du jeton réel ni le test d'accès positif au pilote.

## Retour arrière et vérifications

`Uninstall` vérifie identité de service, arrête le service et demande sa suppression SCM ; il ne supprime pas le dossier de programme. Une erreur avant `New-Service` peut laisser ce dossier alors que `Uninstall` refuse un service absent. Après suppression SCM il faut aussi vérifier son achèvement ; le retrait ciblé du seul dossier créé et de son contenu exige un examen local préalable. Aucun retour arrière réel n'a été exercé. Le script vérifie l'existence de l'EXE, pas l'intégrité de tous les fichiers du paquet : la comparaison du manifeste complet reste un prérequis opérateur.

- Quatre `dotnet build` agent et tests, Debug/Release avec `-p:PlatformTarget=x64` et `--artifacts-path <temp>` : codes 0, zéro avertissement et erreur ; journaux `build-*.log`.
- Tests Release complets : code 0, 30 groupes `OK`, `tests-release.log`. Tests ciblés Debug `--phase10d-service` : code 0, `tests-debug-phase10d.log`.
- `powershell -NoProfile -File windows/client/Kermaria.Client.Tests/test-service-config.ps1` : code 0, `test-service-config.log`. Un premier essai du nouveau test a échoué sur son assertion textuelle ; corrigé avant la validation finale.
- Les suites utilisent notamment des doublures IOCTL et QUIC ; elles ne démontrent aucune trame NDIS ou session QUIC native. La DACL du named pipe est vérifiée localement par une API Windows réelle, ce qui ne vérifie pas la DACL du périphérique noyau distant.

Le transfert automatique de l'archive corrigée a été refusé par le contrôle de sécurité auparavant, selon le dossier de mission. Il n'a pas été retenté ni contourné. La signature du nouveau script, le transfert, l'installation, le démarrage, le test IPC et le retour arrière restent non exécutés. Phase 10D non prouvée de bout en bout.
