# Démarrage automatique du MSI serveur

## Avant et après le correctif

Le 11 décembre, SRV-25 présente le serveur 1.0.65 sous Windows Server. La gestion est `Running` et configurée `Auto`, le moteur provisionné est `Running` en mode `Manual`. RRAS et SSTP répondent avec leurs services propres. Ce relevé est une lecture Kerberos sans modification de SRV-25.

Le MSI 1.0.67 installe déjà la gestion avec un démarrage Windows automatique. La ligne `ServiceControl` ne demandait pas son démarrage à l’installation. Le nouveau paquet demande à Windows Installer de démarrer la gestion et d’attendre son état SCM. La récupération SCM redémarre la gestion après les deux premiers arrêts inattendus, après 60 s, avec remise à zéro du compteur après un jour. Une installation vierge configure uniquement la gestion, dont l’API démarre en boucle locale. Le moteur, les administrateurs, les droits et les objets réseau relèvent toujours de la configuration autorisée. Le moteur déjà provisionné conserve le parcours de rattachement et sa reprise fondée sur le journal de maintenance.

## Vérification du paquet hors installation

RDC-07, 11 décembre. Le build WiX de vérification utilise le payload signé 1.0.67 et la nouvelle source MSI pour produire un paquet de contrôle non diffusé. La lecture directe `MSIDBOPEN_READONLY` montre la seule ligne `ServiceControl` `KermariaVpnServerManagement`, `Event=163` et `Wait=1`. L’ordre lu dans le MSI est `InstallFiles` 4000, vérification des octets 4001, `InstallServices` 5800, rattachement moteur 5802, configuration SCM de récupération 5804, `StartServices` 5900 et `InstallFinalize` 6600.

**PASS structure MSI.** Les 56 assertions du harnais `GuardTests` et les deux tests Python ciblés démarrage et raccourci passent. Deux tests Python historiques de correspondance textuelle échouent aussi sur la version préalable du dépôt, sur le nom d’un argument de signature et le découpage de `EnginePackageRefresh.cs`. Aucun verdict natif de démarrage n’est déduit de ces contrôles. Sur le candidat signé, exercer le code d’installation, l’état neutre sans commande SCM manuelle, le boot avant session, la récupération après arrêt inattendu et les cycles de maintenance prévus, sous Secure Boot et HVCI.

## Mise à niveau réelle sur Windows Server 2025

**PASS 1.0.67 → 1.0.68, démarrage immédiat de la gestion.** MSI 1.0.68 `155d739f`, SHA-256 `1E55DCD8FB7C2FE4F30DBE9353A1B16D2EBB58AE8400D7BBFBE1A04F2407F873`. MSI-FRESH hors réseau, Secure Boot, vTPM et HVCI actifs. Windows Installer retourne 0. Le processus de gestion LocalSystem/Auto, PID 3128, naît à 07 h 46 min 04 s, avant la fin MSI à 07 h 46 min 15 s. L’API répond 200 sur `127.0.0.1:49671`, neutre, sans moteur, administrateur ni réseau. La lecture anonyme de la configuration retourne 401. La validation de la chaîne avec révocation en ligne passe sous LocalSystem pour le MSI et la gestion. SCM déclare deux redémarrages de récupération à 60 s. [Reçu Windows natif](server1068-neutral-autostart-native.json)

**Démarrage après reboot et récupération encore ouverts.** Le redémarrage normal est observé par Hyper-V. La première reprise PowerShell Direct par la référence dédiée est refusée pour identifiants invalides. Aucun nouveau résultat SCM ni API n’est revendiqué après ce boot. [Reçu du blocage après reboot](server1068-boot-access-blocked.json)

Un point froid 1.0.68 `e22ad321-a7da-47b6-b8fe-bc8d70426d1d` garde l’état après le reboot observé. Après l’arrêt normal de 07 h 51, MSI-FRESH revient Off sans NIC sur son point 1.0.67 `d0fdce4c-3f76-4957-a56a-69e9eee1a5ab`. Les parents de disque et les 18 checkpoints sont relus. [Reçu de restitution](server1068-fresh-cold-return.json)

Le candidat serveur 1.0.69 produit sur `530140f7` garde ce démarrage et intègre le quota unicast opt-in du pont. SHA-256 `D9F86E41C9C1A178732CF330C3DD5C47467C440833C233CE39301DC860C7D2EB`. Authenticode, chaîne avec révocation en ligne, CMS et 2 394 associations du cabinet passent sur RDC-07. Le candidat reste en recette interne. [Vérification du quota et protocole physique](../ssl-p1-performance-20261210/QUOTA-PONT-UNICAST-20261211.md)

**PASS boot sans session et récupération SCM, serveur 1.0.69.** Sur MSI-FRESH hors réseau, la mise à niveau 1.0.67 → 1.0.69 rend 0 et démarre la gestion pendant Windows Installer. Au boot Hyper-V suivant, une sonde signée préparée avant reboot rapporte quatre propriétés décisives sous SYSTEM, avant session interactive, gestion Auto/Running, état neutre et API locale 200/401. Hyper-V relit le reçu sans connexion invitée post-boot. Secure Boot, vTPM et HVCI restent actifs. L’arrêt inattendu ciblé du seul PID de gestion rend l’événement SCM 7031, puis un nouveau PID naît 60,11 s plus tard. L’API revient au même état neutre sans commande SCM. Ce scénario n’arrête aucun moteur actif. [Mise à niveau](server1069-upgrade-native.json) · [Reçu boot](server1069-boot-native.json) · [Reçu récupération](server1069-recovery-native.json)

**PASS réparation, désinstallation et réinstallation sous HVCI.** La réparation `/fvamus` rend 0 et Windows Installer relance la gestion en état neutre, avec HTTP 200 et lecture anonyme de la configuration refusée 401. La désinstallation rend 0 et le produit enregistré, le service de gestion et son binaire sont absents. L’installation depuis cet état vierge rend 0 et crée le PID 2240 pendant Windows Installer. La gestion est Auto/LocalSystem, l’API garde l’état neutre 200/401 et le moteur reste absent. Aucune annulation de mise à niveau de la 1.0.69 n’a été engagée avant la pause. [Réparation](server1069-repair-native.json) · [Désinstallation](server1069-uninstall-native.json) · [Installation vierge](server1069-clean-install-native.json)

À 08 h 19 min 19 s Paris, MSI-FRESH revient Off sans NIC sur son point 1.0.67 `d0fdce4c-3f76-4957-a56a-69e9eee1a5ab`. Les 18 checkpoints et la filiation des disques sont conservés. [Reçu du retour final](server1069-pause-return-native.json)

[Action Windows Installer StartServices](https://learn.microsoft.com/en-us/windows/win32/msi/startservices-action) · [Configuration de récupération WiX](https://docs.firegiant.com/wix/schema/util/serviceconfig/)
