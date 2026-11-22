# Recette G3 sur SRV-25 avec le MSI serveur 1.0.26

Le 22 novembre 2026 à 22 h 21, heure de Paris, la console a affiché **« Appliqué par le moteur »** pour le hub **« Qualification Kermaria 20261117 »**. Elle a relu la révision des comptes `2` et la révision signée `3`. Son empreinte `042d158e9289fd2658c0b07930d3a75f659e90b2c9f24c183902a85f48fe74f1` correspond à la réponse authentifiée du moteur. [Capture finale](applique-revision-3-msi-1026.jpg)

## Parcours observé

1. La révision signée `2` a été chargée sur l’instance dédiée. Son point de contrôle existant a été vérifié et enregistré dans le catalogue de l’autorité de qualification.
2. Le compte synthétique `recette-g3-1026` a reçu le droit local L2 en révision des comptes `2`. L’API puis la console ont constaté **« Modification en attente »**, avec un droit L2 à ajouter. [Capture avant publication](modification-en-attente-msi-1026.jpg)
3. La console issue du MSI 1.0.26 a préparé et publié la révision `3`. La revue contenait une nouvelle liaison L2 pour ce compte sur le port `41414017` et le VLAN de qualification `4017`. Le port n’a reçu aucune règle de trafic. Le point de contrôle de la révision `3` a été enregistré via le parcours de garde sur la même machine. L’ancrage est identique et la chaîne a été vérifiée. [Capture de la revue](revue-revision-3-msi-1026.jpg)
4. Le premier `--check-config` a rencontré un partage de fichier Windows refusé (`os error 32`) pendant que la révision `2` tournait encore. L’arrêt du seul moteur de qualification a libéré son état. Le second contrôle a rendu `0`. Le moteur extrait du MSI a démarré sur `127.0.0.1:28443` et `127.0.0.1:29443` et a annoncé la révision `3` avec exactement le droit L2 attendu. Le journal anti-rejeu de qualification a progressé de `612` à `918` octets en place.

Cette recette valide la publication, le chargement et la concordance des droits administrés. Le moteur tournait en mode certificat sur la boucle locale et la liaison de recette était sans règle de trafic. L’observation concerne l’application de la politique par le moteur.

## Package et isolation

`Releases/Kermaria-VPN-Server-1.0.26-x64.msi` est issu de `8d1b74689ea6c9afc05796416304c448bde10088`. Version lue dans la table MSI `1.0.26`, Authenticode `Valid`, SHA-256 `68F4E8E9D856B66DD00EC7BB2EE06C5A5243A5FEA720DABCFDEB9E931495B955`. Le contrôle des valeurs connues relève 38 références PKI internes. La localisation dans les octets attribue 36 correspondances aux tables Authenticode des exécutables et deux au CMS du manifeste. Le package est destiné à la qualification interne avec cette signature.

Le package a été extrait avec `msiexec /a` dans un dossier de qualification protégé. L’empreinte concordait après copie. La console extraite a utilisé temporairement le point d’entrée habituel. À la fin, le service de gestion d’origine a été rétabli et le test HTTPS strict a renvoyé `200`. L’installation enregistrée est toujours `1.0.25`. Le service `KermariaVpnServerEngine` est resté arrêté. Son binaire, ses fichiers de provisionnement et l’entrée de raccordement de l’organisation `Kermaria` ont conservé leurs empreintes. Le moteur de qualification est accessible uniquement en boucle locale sous la tâche temporaire, jusqu’au terme prévu le 23 novembre à 00 h 21, heure de Paris.
