# Contrat MSI du service de mise à jour — RC2 LAB_ONLY

Le projet `windows/client/Kermaria.Update.Service` fournit `Kermaria.Update.Service.exe`. Le MSI le publie en `win-x64` autonome sous `[INSTALLFOLDER]updater`, puis crée le service SCM distinct `KermariaVpnUpdate` avec l'argument `--service`, compte LocalSystem, démarrage manuel et SID de service `unrestricted`. Le service n'est pas démarré par l'installation.

Sa configuration et son journal anti-rejeu résident sous `%ProgramData%\KermariaVPN\Update`, hors des composants MSI. Ils doivent être provisionnés avec des ACL protégées et des ancres de confiance approuvées avant de démarrer le service. Le MSI préserve ce dossier lors d'une réparation, mise à niveau ou désinstallation. Le prévol refuse un service `KermariaVpnUpdate` historique, actif ou ne pointant pas vers le chemin possédé par ce MSI. Aucun pilote n'est installé.

**Limite fonctionnelle actuelle :** le service consulte, télécharge et vérifie, puis efface le paquet préparé ; il ne déclenche pas `msiexec`. L'installation exclusive, le résultat après mise à niveau de son propre binaire, le rollback et la remontée vers la console restent à implémenter et à qualifier. L'inclusion du service dans les tables MSI ne constitue pas une mise à jour automatique opérationnelle.

Après raccordement du protocole complet, vérifier sur VM DEV l'installation, la réparation, la mise à niveau et la désinstallation des **deux** services, leurs SID, leurs chemins, les données préservées et la reprise du polling. Toute mise à niveau initiée par le service doit arrêter et libérer sa propre image avant le remplacement, puis obtenir une preuve de santé et un résultat depuis la nouvelle version ; le contrôle SCM seul ne prouve pas ce cycle.
