# Maintenance des candidats Windows du 12 décembre 2026

## Publication et préproduction

Les MSI serveur 1.0.70 et client 1.0.22, les fichiers de contrôle SHA-256 et les provenances ont été copiés et relus dans les emplacements de recette interne de la racine officielle. Les six fichiers sont ignorés par Git. Sur SRV-25 le dépôt du MSI 1.0.70 passe Authenticode et la vérification en ligne. À 09 h 53, le moteur actif est encore la 1.0.69. [Paquets et état du moteur](preproduction-1069.json)

Les deux sondes TLS vers SRV-25 depuis le canal opérateur négocient TLS 1.3, ALPN kermaria/4 et TLS_AES_256_GCM_SHA384. Elles retrouvent la même empreinte DER, avec contrôle du nom et de révocation actif. Une sonde du serveur vers lui-même reçoit un abandon de connexion. Son adresse propre ne figure pas parmi ses pairs autorisés. La lecture effective-sessions reçoit HTTP 401 avec le rôle d’observation. Le statut agrégé autorisé indique zéro session et un pont VLAN 61 ouvert, 148 036 trames capturées et zéro injectée à 09 h 42. Les compteurs décrivent l’état du pont. La mesure de trafic VPN de bout en bout reste ouverte.

L’interruption de Codex a fait perdre les reçus de fin des deux premiers essais MSI sur invités isolés. Le retour natif des deux invités à l’arrêt a été relu avec les parents d’origine et les 18 et 3 checkpoints intacts à 09 h 36. Les opérations suivantes disposent de leurs propres reçus.

## Mise à niveau du client peuplé

**PASS dans la fixture Windows 11 isolée.** Le harnais initial encapsulait les six fichiers de l’inventaire dans un tableau à une entrée sous Windows PowerShell 5.1. La reproduction indépendante a montré le type Object[] au lieu de String pour le premier chemin. Après correction du lecteur, les six références ont été contrôlées. La première annulation native après InstallInitialize et InstallFiles a rendu 1602. L’état des services, la version, les images, les fichiers et leurs DACL sont revenus à l’identique. [Reçu du client](client1022-upgrade.json)

L’installation avec conservation a ensuite rendu 0. Le client 1.0.22 présente les deux profils L2 et L3 historiques en Idle par IPC. Les quatre services automatiques sont actifs, l’updater est désactivé et arrêté. Le point d’origine, les trois checkpoints et l’absence de NIC attachée ont été vérifiés après arrêt de l’invité.

## Annulation de la mise à niveau du serveur

**Partiel sur Windows Server 2025, Secure Boot, vTPM et HVCI actifs.** Le harnais ServerMsiCancellation.cs a demandé l’annulation après InstallExecute et InstallFiles pour la mise à niveau 1.0.67 vers 1.0.70. Windows Installer a rendu 1602. La 1.0.67 redevient l’unique version attendue, avec le même SHA-256 de gestion, le service Auto et Running, son API locale neutre et aucun moteur. Le journal signale une erreur ignorée pendant la restauration. Le résultat intégral reste en réserve. Le retour Hyper-V à froid est vérifié séparément. [Reçu de l’annulation serveur](server1070-cancellation.json)

## Windows 11 vierge, démarrage avant session et reprise

Le 12 décembre sur le build 26200, le MSI client 1.0.22 a rendu 0 sur une base vierge, sans opt-in d’accès. Les trois images contrôlées sont signées et leurs SHA-256 correspondent à l’extraction. Au démarrage suivant, les quatre services sont Running/Auto sous LocalSystem en session 0, avant toute ouverture interactive. L’updater est Disabled/Stopped. Aux six contrôles, le client reste Idle, avec zéro profil, zéro autorisation et un refus du profil inconnu. Secure Boot est actif et HVCI inactif. [Reçu du cycle Windows 11](client1022-lifecycle.json)

La réparation retourne 0, son annulation 1602 après InstallInitialize et InstallFiles. Le processus du seul gestionnaire de notification de la fixture est interrompu. SCM consigne l’événement 7031 et le service revient en 11,16 s avec un nouveau PID. Les autres PID sont stables. La désinstallation rend 0 avec retrait du produit, des cinq services et des trois images vérifiées. La réinstallation rend 0 et les états de départ sont de nouveau observés. L’arrêt normal, la filiation d’origine, les trois checkpoints et l’absence de NIC attachée sont confirmés après retour Hyper-V.
