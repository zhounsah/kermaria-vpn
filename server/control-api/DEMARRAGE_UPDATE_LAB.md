# Démarrage du stockage de mises à jour LAB_ONLY

Cette fonctionnalité est désactivée par défaut. Les routes administratives répondent `503` lorsqu'aucun stockage n'est activé. Aucun chemin de livraison machine, aucune publication et aucune installation ne sont ouverts par cette configuration.

## Prérequis explicites

- Machine Windows DEV autorisée, stockage sur volume local fixe ; chemins UNC, points de jonction et autres reparse points sont refusés. Le répertoire utilisé est `%ProgramData%\KermariaVPN\DEV\Update`, avec un sous-répertoire `store` préexistant.
- Provisionner ces deux répertoires et leurs ACL avant le démarrage. Les propriétaires doivent être SYSTEM ou Administrateurs intégrés ; aucune autre identité ne doit avoir de droit d'écriture, suppression, changement d'ACL ou prise de propriété sur ces répertoires, leurs fichiers ou leurs objets hérités. Les ancêtres ne doivent pas permettre à une identité non fiable de remplacer ou supprimer ces chemins. Les règles ambiguës sont refusées.
- Fournir `update-config.json` dans le répertoire `Update` avec la même protection. Il contient uniquement des **clés publiques** ECDSA P-256 au format SubjectPublicKeyInfo DER en Base64 canonique. Les clés privées restent hors de ce fichier et du dépôt. L'identité de signature de code Authenticode doit être distincte de la CA VPN et reste à qualifier séparément.
- Les paramètres d'administration LAB_ONLY habituels de l'API, dont l'organisation, doivent être valides. L'organisation de la configuration doit leur correspondre exactement.

Exemple de forme, sans valeur réelle :

```json
{"schema":"kermaria-update-store-v1","mode":"LAB_ONLY","organization":"org-lab","catalogPublicKey":"<SPKI_P256_BASE64>","packagePublicKey":"<SPKI_P256_BASE64>"}
```

Les champs inconnus, dupliqués, absents, les clés privées ou les clés d'une autre courbe sont refusés. La configuration, sa liaison, les fichiers du stockage et leurs ACL sont recontrôlés pendant les opérations. L'API ne crée pas les répertoires et ne corrige pas leurs ACL.

## Initialisation et démarrage

Après provisionnement autorisé, définir `KVPN_LAB_UPDATE_STORE=LAB_ONLY`, puis exécuter une seule fois le programme avec l'argument `--initialize-update-store`. La commande crée `store.binding`, l'état initial et le journal des ordres machine dans `store`, puis s'arrête sans lancer le serveur. Elle refuse l'état ou la liaison déjà présents. Sans cette variable, l'initialisation est refusée.

Au démarrage normal, la même variable active l'ouverture du stockage préalablement initialisé. La liaison fixe l'organisation et les deux clés publiques. Une configuration invalide, une ACL non fiable, une liaison incohérente ou un état absent/corrompu arrête le démarrage ; le processus ne retombe pas silencieusement en mode activé. Une modification de configuration pendant le fonctionnement rend les opérations indisponibles. Sans variable, aucun stockage n'est ouvert.

Une interruption pendant la première initialisation peut laisser une liaison ou un état sans journal machine : aucune réinitialisation ni suppression automatique n'est effectuée. Une procédure d'analyse et de reprise administrée est nécessaire. La rotation des clés, la restauration et l'ancrage anti-retour arrière privilégié ne sont pas développés ; ne pas supprimer ou recréer les fichiers pour contourner une erreur.

## Vérifications et limites

Les tests locaux utilisent des contrôles d'ACL simulés pour l'initialisation positive et testent le refus d'un répertoire utilisateur non protégé sur Windows. Ils ne prouvent pas un démarrage sous SCM, un provisionnement réel des ACL ou une activation en VM DEV. Le stockage conserve les paquets en quarantaine ; Authenticode, pin de signature, contrôle d'appartenance des cibles et validation directe du catalogue par le client restent nécessaires. Aucun état d'installation ou de connexion n'est inféré.

Un stockage créé avant l’ajout du journal machine ne démarre pas automatiquement : son absence est aussi compatible avec une perte ou une suppression du journal. Ne pas recréer ce journal par simple absence. Une migration explicite exige une preuve externe de l’historique et une procédure de réconciliation avant activation ; elle n’est pas encore implémentée.

## Console locale

Le bundle Web compilé peut être placé dans `wwwroot` à côté de `Kermaria.ControlApi.exe`. L'API le sert uniquement sur son listener d'administration `127.0.0.1` ; les chemins `/api` et `/machine` ne sont jamais servis comme fichiers statiques. Configurer `KVPN_LAB_WEB_ORIGIN` avec l'origine locale exacte, par exemple `http://127.0.0.1:5088`, et ouvrir cette adresse depuis une session autorisée de la VM. Les ressources statiques ne nécessitent pas de session ; toutes les routes API conservent leur authentification et les mutations leur contrôle CSRF. Les tests HTTP locaux couvrent le fichier statique et le refus d'accès anonyme à l'API, y compris si un fichier homonyme existe dans `wwwroot`. La console et la VM ne sont pas encore qualifiées ensemble.
