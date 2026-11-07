# RC2 LAB_ONLY — prévol du relais automatique (7 novembre 2026)

## Correction en source

Le commit `d8fa893` fait contrôler l'agent VPN `Stopped/Disabled` et le miniport Kermaria `Down` avant que le service de mise à jour consulte le catalogue et réserve un ordre. `UpdateHandoff.Start` revérifie les deux états sous son mutex avant de créer les fichiers durables du relais. Le helper conserve ses vérifications après l'arrêt SCM de l'updater et juste avant `msiexec` ; un changement d'état après le prévol initial reste refusé.

Cette correction évite qu'une machine manifestement non prête, notamment le clone dont l'agent est `Stopped/Manual`, ne télécharge un paquet puis ne crée un relais que le helper refusera aussitôt. Une transaction déjà en attente continue d'être traitée par la branche de réconciliation avant le nouveau prévol ; aucun résultat d'installation n'est inventé.

`dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release --no-restore` a réussi localement. Le scénario ajouté simule une maintenance d'abord indisponible puis disponible : aucun polling ni relais avant disponibilité, un seul polling et un seul relais ensuite. `dotnet build` du même projet en Release avec `-warnaserror --no-restore` a réussi, zéro avertissement et zéro erreur. Les doubles de ce scénario ne démontrent aucun état SCM, miniport, mTLS ou MSI natif.

## Limites actuelles

Le MSI `0.1.3` installé sur le clone provient de `837e7cd` et ne contient **pas** cette correction. Aucun nouveau MSI n'a été construit ou installé depuis `d8fa893`. Le passage sûr et durable de l'agent du mode `Manual` vers `Disabled`, puis la restauration de sa configuration, restent à concevoir et qualifier. Sans cette étape ou une politique machine qui prépare explicitement la maintenance, la mise à jour automatique depuis l'état installé par défaut reste NO-GO. Le serveur DEV n'a toujours ni listener machine actif, ni catalogue, paquet ou ordre publié.

L'API administrative `/api/v1/updates/results` expose les résultats persistés liés aux ordres et la console les lit. Elle ne reçoit pas d'observation périodique du `ProductVersion` MSI installé : un résultat historique `installed` ne prouve pas la version actuelle d'un poste. La colonne de version reste donc « version inconnue » tant qu'un relevé machine authentifié et daté n'est pas implémenté.
