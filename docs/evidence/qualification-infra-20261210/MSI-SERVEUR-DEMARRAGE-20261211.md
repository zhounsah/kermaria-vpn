# Démarrage automatique du MSI serveur

## Avant et après le correctif

Le 11 décembre, SRV-25 présente le serveur 1.0.65 sous Windows Server. La gestion est `Running` et configurée `Auto`, le moteur provisionné est `Running` en mode `Manual`. RRAS et SSTP répondent avec leurs services propres. Ce relevé est une lecture Kerberos sans modification de SRV-25.

Le MSI 1.0.67 installe déjà la gestion avec un démarrage Windows automatique. La ligne `ServiceControl` ne demandait pas son démarrage à l’installation. Le nouveau paquet demande à Windows Installer de démarrer la gestion et d’attendre son état SCM. La récupération SCM redémarre la gestion après les deux premiers arrêts inattendus, après 60 s, avec remise à zéro du compteur après un jour. Une installation vierge configure uniquement la gestion, dont l’API démarre en boucle locale. Le moteur, les administrateurs, les droits et les objets réseau relèvent toujours de la configuration autorisée. Le moteur déjà provisionné conserve le parcours de rattachement et sa reprise fondée sur le journal de maintenance.

## Vérification du paquet hors installation

RDC-07, 11 décembre. Le build WiX de vérification utilise le payload signé 1.0.67 et la nouvelle source MSI pour produire un paquet de contrôle non diffusé. La lecture directe `MSIDBOPEN_READONLY` montre la seule ligne `ServiceControl` `KermariaVpnServerManagement`, `Event=163` et `Wait=1`. L’ordre lu dans le MSI est `InstallFiles` 4000, vérification des octets 4001, `InstallServices` 5800, rattachement moteur 5802, configuration SCM de récupération 5804, `StartServices` 5900 et `InstallFinalize` 6600.

**PASS structure MSI.** Les 56 assertions du harnais `GuardTests` et les deux tests Python ciblés démarrage et raccourci passent. Deux tests Python historiques de correspondance textuelle échouent aussi sur la version préalable du dépôt, sur le nom d’un argument de signature et le découpage de `EnginePackageRefresh.cs`. Aucun verdict natif de démarrage n’est déduit de ces contrôles. Sur le candidat signé, exercer le code d’installation, l’état neutre sans commande SCM manuelle, le boot avant session, la récupération après arrêt inattendu et les cycles de maintenance prévus, sous Secure Boot et HVCI.

Références : [Action Windows Installer StartServices](https://learn.microsoft.com/en-us/windows/win32/msi/startservices-action) · [Configuration de récupération WiX](https://docs.firegiant.com/wix/schema/util/serviceconfig/).
