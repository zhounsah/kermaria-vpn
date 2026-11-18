# Captures réelles de la console — nuit du 17 novembre 2026

Ce dossier contient des captures réelles converties en PNG sans retouche du contenu, de fenêtres réellement affichées sur SRV-25, observées par la session RDP `KERMARIA-SRV-25.home.bzh`. Aucun écran n’est un mock ou une image générée.

| Fichier | Version observée | Écran / contrôle | Limite |
|---|---|---|---|
| `20261117005924-srv25-1.0.9-parametres-avant.png` | MSI serveur 1.0.9 vérifié par inventaire registre | Paramètres, navigation et absence des anciennes rubriques d’exploitation ; référence avant unification | Écran de console réel ; ne démontre ni moteur démarré ni trafic VPN |

La version est déterminée par l’inventaire du paquet installé, pas par une métrique inventée dans la page. Les captures évitent les mots de passe, jetons et clés privées. Les tests de compilation, d’installation, d’authentification et de trafic seront consignés séparément au fur et à mesure, sans qualifier HA ou mises à jour à partir d’un simple écran.

Précontrôles SRV-25 : console 1.0.9, service gestion en cours, endpoint local `127.0.0.1:9443`, moteur absent ; port TCP443 réservé par HTTP.sys/SstpSvc. Essais de bind exclusif sur IPv4 loopback et IP de SRV-25 refusés (`AccessDenied`) ; aucun service tiers arrêté. Sauvegarde privée et cohérente de la configuration et de l’installation effectuée sur SRV-25 avant toute mise à jour, avec redémarrage du seul service de gestion et comparaison de l’empreinte du fichier d’historique.

## Format et état de la comparaison

Le fournisseur de capture a rendu un JPEG : le fichier `.source.jpg` est conservé et sa conversion PNG n’a modifié aucun élément de l’écran. L’horodatage du nom correspond à la collecte ; la version provient du précontrôle d’inventaire.

La comparaison visuelle après changement reste à faire sur l’instance opérationnelle. La préparation de mise à niveau a été refusée par la revue automatique avant exécution, et l’accès Web existant nécessite une reconnexion administrateur. Aucune capture locale factice n’a été substituée à cette preuve.

Décisions UX traduites dans le code et à contrôler visuellement : restaurer toutes les rubriques d’exploitation dans la navigation ; séparer état observé, absence de données et fonction indisponible ; ne pas afficher zéro session en cas d’échec de lecture ; séparer publication des droits, confiance et application moteur ; demander explicitement l’interruption du service ; bloquer la reprise si une transition précédente est inachevée ; exporter le profil par téléchargement explicite. Ces décisions ne sont pas présentées comme issues d’une capture après encore absente.

Les compilations et tests locaux sont détaillés dans `../local-validation.json`, et les MSI candidats dans `../INSTALLERS.md`. Ils ne qualifient pas l’installation, l’authentification ou le trafic sur SRV-25. Le HA et la distribution des mises à jour restent séparément non qualifiés.

## Reprise du 17 novembre, 10 h 26–10 h 40 (Europe/Paris)

La lecture native du registre de SRV-25 observe désormais le MSI 1.0.11, service de gestion en cours, sans moteur installé. Cette mise à niveau était déjà effectuée au contrôle de reprise ; elle n’est pas attribuée aux commandes de l’agent, précédemment refusées. L’utilisateur a reconnecté la console administrateur. Quatre captures réelles supplémentaires sont archivées en PNG, avec sources JPEG : vue d’ensemble, politiques signées, diagnostics et mises à jour. Aucun secret n’y figure.

La navigation restaurée est visible. Les observations moteur restent à « inconnu » en l’absence de raccordement. Défauts visuels observés : formulaire des politiques trop compact et en ligne, code interne de raison exposé, horodatage ISO mal présenté. Correctifs locaux dans styles.css et CommercialOperations.tsx ; compilation Web réussie, vérification ciblée de 25 contrôles réussis et un contrôle d’API ignoré selon le rapport du worker. Le rendu de ces correctifs n’est pas encore déployé ni capturé : ne pas appeler ces PNG des captures du correctif.

Précontrôle natif indépendant de l’engine VPN : essai SslStream TLS 1.3/mTLS échoué ; aucun tunnel ni trafic VPN prouvé. Diagnostic séparé : les clés privées choisies peuvent signer, mais les deux chaînes sélectionnées sont refusées avec la révocation en ligne (OfflineRevocation, RevocationStatusUnknown). Aucun contrôle de certificat n’a été désactivé. Le port 443 demeure réservé par HTTP.sys/SstpSvc et aucun pilote Ethernet Kermaria/Wintun/TAP/WireGuard n’est observé. Ces résultats ne constituent pas une qualification L2/L3, HA ou distribution des mises à jour.

### Contrôle du contexte de service — reprise

Le résultat `OfflineRevocation` ci-dessus provenait du contexte WinRM de l’opérateur. Un contrôle séparé, lancé sous LocalSystem sur SRV-25, valide les deux chaînes avec la révocation en ligne et aucun statut d’erreur. Aucun changement de CA, d’ancrage ou de protection de révocation n’a été appliqué.

Une fixture Schannel native sous LocalSystem a ensuite établi TLS 1.3 avec authentification mutuelle, vérification des certificats par Windows et échange PING/PONG. Les deux tâches planifiées temporaires de contrôle ont été retirées après leur exécution. Les scripts et résultats de cette fixture restent dans un répertoire de qualification privé sur SRV-25. Les résultats sont archivés dans `../native-chain-system.json` et `../native-schannel-system.json`.

**Limite : cette fixture utilise SslStream/Schannel et les certificats machine existants, pas l’entrée Rust du moteur VPN. Elle prouve la possibilité TLS/mTLS du contexte système et l’échange de données chiffrées de la fixture ; elle ne prouve aucune session KVP, aucun trafic VPN L2/L3, aucun HA ou déploiement de mise à jour.**

Captures collectées après la reprise, version serveur 1.0.11 observée au registre :

- `20261117102753-srv25-1.0.11-vue-ensemble-apres.png` : navigation unifiée et états inconnus du moteur non raccordé.
- `20261117102830-srv25-1.0.11-politiques-avant-revue.png` : formulaire réel à corriger visuellement, sans droit ajouté ni autorité créée.
- `20261117102847-srv25-1.0.11-diagnostics.png` : réponse réelle de l’API de diagnostic, limitée au processus de gestion.
- `20261117102952-srv25-1.0.11-mises-a-jour.png` : import signé disponible, stockage non configuré et livraison non raccordée explicitement affichés.
