# MSI serveur 1.0.65 — qualification P2 sous HVCI

Le 11 décembre 2026, MSI‑FRESH a exercé le paquet signé exact `574A7DB416B8398E652CC3DA08452351ACFD2D20ED91F704F964618D1F02C1AF`, issu de `708461ae`, sur Windows Server 2025 Standard 26100 isolé. Secure Boot, TPM et HVCI sont actifs. Le banc reste sans carte et l’enveloppe maximale relevée avant ouverture est de 20 Gio. Le point froid `69ff3ad9-d882-43d8-830b-c676333fdb64` conserve l’état du banc, à partir de la chaîne de disques du point HVCI attribué. Aucun changement de l’ancien staging L3 ni accès à SRV‑25. [Reçus natifs](msi65-hvci-native-cycle.json)

| Scénario | Verdict et preuve |
| --- | --- |
| Confiance du paquet et de la gestion | **PASS.** Authenticode et révocation `Online / ExcludeRoot / NoFlag` sous LocalSystem pour le MSI avant exécution puis pour le MSI et la gestion `313D958F…A785` après mise à niveau. Codes de tâche 0 et tâches retirées. |
| Mise à niveau 1.0.64 → 1.0.65 | **PASS**, code Windows Installer 0 à 00 h 43 min 44 s Paris. ProductCode 1.0.65 et binaire de gestion exacts. La gestion répond HTTP 200 sur la boucle locale avec produit sans administrateur ni objet réseau et admission fermée. |
| Réparation native | **PASS**, `/fvamus` code 0 à 00 h 47 min 16 s. Le binaire conserve son empreinte. Le contrôle initial utilisait encore le port 49671. La relecture du socket détenu par le service identifie 49673 et confirme HTTP 200 et le même état neutre, sans relancer la réparation. |
| Désinstallation et réinstallation vierge | **PASS**, deux codes 0. Après retrait, le produit et les services sont absents. La réinstallation ramène le paquet exact et la gestion neutre HTTP 200 à 00 h 53 sur la boucle locale. Aucun moteur n’est créé ou lancé. |
| Annulation native depuis la base .64 | **PARTIAL.** Le pilote demande l’annulation après `InstallExecute` et `InstallFiles`. Code 1602. La 1.0.64 et son service Running sont rétablis, la 1.0.65 absente et l’empreinte de gestion identique. Le journal contient `Error in rollback skipped. Return: 5` après `RestoreKermariaServerServices`. L’annulation et les éléments de retour mesurés sont confirmés, avec réserve sur le rollback intégral. |
| Restitution Hyper‑V | **PASS.** Le point froid est restauré. Windows confirme la 1.0.64 Running, l’absence de la 1.0.65 et HVCI, TPM et Secure Boot actifs. L’invité est `Off` à 00 h 58 min 02 s Paris avec zéro NIC et les 13 checkpoints préservés. |

Les verdicts couvrent l’installation neutre et la gestion locale. La continuité de droits, journaux et révocations peuplés ainsi que la production restent hors du périmètre de cet essai.

## Rejeu unique du 11 décembre et conservation du journal

L’annulation revient à `1602`, après `InstallExecute`, `InstallFiles` et le callback. La 1.0.64 reste enregistrée, le service est `Running` et son API conserve son SHA‑256. Le journal MSI brut de **1 549 930 octets** a été exporté avant le retour Hyper‑V et relu au même SHA‑256 dans l’invité, sur SRV‑01 et sur RDC‑07. Sa copie opérateur protégée est hors Git, dans `.codex/builds/p2-server1065-20261211/rollback-brut-rejeu-20261211-0105/cancel-1065.log`. Empreinte `9DEDE642FBE8288675CFDCD2BE8757C22CF5FE8CC12010EB2CC9D4D6AFD0B7F2`.

Les lignes 5937–5940 enchaînent `ActionStart(RestoreKermariaServerServices)`, `CustomActionRollback`, `End`, puis `Error in rollback skipped. Return: 5`. Aucun retour séparé propre à l’action ne figure dans cette séquence. La table Microsoft des valeurs de retour d’actions ne tranche pas ce message interne. [Valeurs de retour des actions Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/logging-of-action-return-values)

À 01 h 18 min 57 s, LocalSystem a constaté que le journal protégé du ProductCode 1.0.65 et son marqueur `binding-rollback` étaient tous deux absents avant restitution. Aucun octet de journal protégé n’a été lu. Les preuves vérifient le retour de la version et du service et l’absence de ces deux fichiers. Elles ne suffisent pas à lever la réserve sur l’ensemble de la transaction.

À 01 h 23 min 40 s Paris, la relecture Hyper‑V confirme MSI‑FRESH `Off`, zéro NIC et 13 checkpoints. Le disque actif est présent et pointe sur le parent du point froid `69ff3ad9-d882-43d8-830b-c676333fdb64`. L’ancien disque transitoire avait disparu pendant la restauration, provoquant une première lecture `Get-VHD` en échec. Aucun démarrage de vérification supplémentaire. [Rejeu, extrait complet de la séquence et marqueurs](msi65-hvci-cancellation-replay.json)

La valeur `5` peut désigner une action réussie dans le journal Windows Installer. Dans ce reçu, le message se trouve après `End` et la trace d’appel de `RestoreKermariaServerServices`, sans résultat individuel de cette action. La restauration Hyper-V remet l’invité à un état antérieur à la création du journal brut. Le reçu conserve son empreinte et les lignes extraites. Le rejeu doit conserver le journal MSI brut et vérifier l’état du journal de restauration avant tout retour Hyper-V. [Valeurs d’action dans les journaux Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/logging-of-action-return-values).
