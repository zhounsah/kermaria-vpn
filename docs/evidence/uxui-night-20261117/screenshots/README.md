# Captures réelles de la console — nuit du 17 novembre 2026

Ce dossier contient des PNG bruts de fenêtres réellement affichées sur SRV-25, observées par la session RDP `KERMARIA-SRV-25.home.bzh`. Aucun écran n’est un mock ou une image générée.

| Fichier | Version observée | Écran / contrôle | Limite |
|---|---|---|---|
| `20261117005924-srv25-1.0.9-parametres-avant.png` | MSI serveur 1.0.9 vérifié par inventaire registre | Paramètres, navigation et absence des anciennes rubriques d’exploitation ; référence avant unification | Écran de console réel ; ne démontre ni moteur démarré ni trafic VPN |

La version est déterminée par l’inventaire du paquet installé, pas par une métrique inventée dans la page. Les captures évitent les mots de passe, jetons et clés privées. Les tests de compilation, d’installation, d’authentification et de trafic seront consignés séparément au fur et à mesure, sans qualifier HA ou mises à jour à partir d’un simple écran.

Précontrôles SRV-25 : console 1.0.9, service gestion en cours, endpoint local `127.0.0.1:9443`, moteur absent ; port TCP443 réservé par HTTP.sys/SstpSvc. Essais de bind exclusif sur IPv4 loopback et IP de SRV-25 refusés (`AccessDenied`) ; aucun service tiers arrêté. Sauvegarde privée et cohérente de la configuration et de l’installation effectuée sur SRV-25 avant toute mise à jour, avec redémarrage du seul service de gestion et comparaison de l’empreinte du fichier d’historique.
