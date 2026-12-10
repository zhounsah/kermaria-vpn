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
