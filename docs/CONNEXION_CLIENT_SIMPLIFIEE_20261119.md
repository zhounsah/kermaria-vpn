# Connexion Windows simplifiée et cible liée au profil

19 novembre 2026. Base : `ad74b637`, dépôt officiel, branche `main`.

Suite du même jour : le raccordement d’import mentionné comme prochaine étape a été implémenté ; voir [l’import commercial et ses preuves natives](IMPORT_PROFIL_COMMERCIAL_20261119.md). Les limites de déploiement et de recette VPN restent distinctes.

## Résultat local

Le client actif remplace les trois sélections hub, protocole et profil par un choix de connexion qui affiche son serveur, son hub, son organisation et son protocole. Les connexions proviennent toujours des profils fournis par le service. Une connexion unique peut être présélectionnée, sans démarrer de tunnel. Plusieurs connexions exigent un choix ; un profil supprimé ou modifié ne sélectionne pas automatiquement une autre cible.

Le choix L2/L3 reste disponible pour les profils qui le prennent en charge. Un profil explicitement Ethernet DHCP prépare le mode L2, seul mode compatible avec son adressage. L'inventaire des cartes TAP/Kermaria est demandé automatiquement au premier passage en L2. Une seule carte peut être présélectionnée ; plusieurs cartes exigent un choix. Un échec d'inventaire reste distinct d'un inventaire vide et se relance manuellement. Le GUID reste accessible dans les détails.

Le dialogue de compte et mot de passe affiche le serveur, le hub et l'organisation. La sélection, la couche et la carte sont capturées avant son ouverture ; les actualisations sont bloquées pendant la saisie. Annuler ne transmet aucune commande VPN.

## Contrôle de la cible effective

`ClientConnectionProfiles.Load` projette l'empreinte SHA-256 du profil typé complet, calculée par le mécanisme existant `InstalledPolicy.Hash`. Le client renvoie cette empreinte avec sa demande. Elle traverse le parse strict du superviseur, sa retransmission au tunnel et la capture de l'intention de connexion.

Le préflight refuse une empreinte différente ou absente pour les profils `DirectoryPassword` et `CommercialCertificate`, avec le résultat `profile_changed`. `L3ActiveSession.RunAsync` vérifie de nouveau le profil réellement chargé, avant le transport et l'admission. Cette seconde vérification ferme également la course où un profil historique est remplacé sous le même ID par un profil commercial après le préflight. Les appels administrés Wintun et le démarrage automatique transmettent l'empreinte du profil qu'ils ont lu.

L'empreinte lie la demande à sa configuration ; elle n'accorde aucun droit. Les contrôles existants TLS, nom et certificat serveur, racine de confiance, politique signée, admission, révocation, anti-rejeu et droits de couche restent nécessaires. Aucun certificat n'est accepté automatiquement et aucun secret n'est enregistré par ce lot.

Client, superviseur et moteur doivent être livrés ensemble. Un service ancien sans empreinte empêche le nouveau client d'ouvrir une connexion commerciale et demande une mise à jour. Un ancien client sans empreinte est refusé par le nouveau moteur pour ces profils. Aucun nouvel essai dépourvu de la liaison n'est effectué pour contourner cette incompatibilité. Les opérations historiques sans authentification commerciale conservent leur ancien format.

## Preuves

Les sorties et la capture sont dans [le dossier de preuves](evidence/connection-ux-20261119/README.md).

- Suite client : 58 contrôles supplémentaires sur les choix, changements de cible, capacités, profils DHCP et ambiguïtés des cartes ; suites de contrats existantes passantes.
- Suite agent `--connection-snapshot` : 39 contrôles couvrant sérialisation UI, retransmission du superviseur, parse moteur, changement de profil, hash absent/invalide, passage historique vers commercial et absence de reconnexion automatique sur cette erreur.
- Application de test WPF distincte : 20 contrôles natifs de l'interface, du dialogue annulé, du gel des actualisations, de l'inventaire indisponible, d'un service ancien et d'une installation sans profil. Fixtures uniquement ; aucun IPC, mot de passe réel ou appel VPN.
- Suites `--managed-local`, `--profile-trust-root` et `--canonical-root` passantes. La partie de `--canonical-root` exigeant l'absence de la racine réelle est ignorée car cette racine existe déjà ; aucune modification de cette racine.
- Build Release du client WPF via ses tests et build Release du ServiceHost réussis ; zéro erreur. Le build ServiceHost rapporte zéro avertissement.
- Capture du client WPF inspectée via le contrôleur Windows, données fictives et bandeau `LAB_ONLY`, état déconnecté.

Revue indépendante du diff effectuée manuellement. Le skill `review-agent` n'a pas été trouvé dans les emplacements de skills/plugins installés ; aucune exécution de ce skill n'est revendiquée. Les constats sur la course de profil et sur l'appel Wintun administré ont été corrigés.

## Limites et prochaine étape

Ce lot est du code intégré et vérifié localement. Aucun nouveau MSI signé, déploiement ou changement d'infrastructure. Il ne qualifie pas un tunnel TLS, un bail DHCP distant, un pont physique ni une recette L2 de bout en bout.

Le nettoyage ciblé de `.codex/connection-ux-20261119` et des seuls `bin/obj` du nouveau projet `UiTests` a été refusé avant exécution par le contrôle automatique (`blocked by policy`). Ces sorties temporaires sont conservées, sans nouvelle tentative équivalente ; aucun espace libéré n'est revendiqué. Les preuves utiles ont été archivées séparément dans `docs/evidence/connection-ux-20261119`.

La première installation conserve un raccordement manquant : la console télécharge un profil commercial candidat, tandis que le bouton d'enrôlement WPF attend un `ManagedEnrollmentBundle` LAB distinct. La prochaine étape est un parcours commercial d'import/distribution du profil et de ses éléments de confiance publics, validé avant publication dans le stockage protégé. Une saisie directe « serveur + compte » nécessite aussi une découverte authentifiée de la configuration et un établissement explicite de la confiance ; ce lot ne les simule pas.
