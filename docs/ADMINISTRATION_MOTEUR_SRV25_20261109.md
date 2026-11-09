# Administration du moteur réel — SRV-25, 9 novembre 2026

**Résultat livré : la console HTTPS 5090 est raccordée au moteur QUIC actif.** La lecture native et le navigateur authentifié Windows observent le hub srv25-hub, les ports 1 et 2, RDC-07 connecté et la passerelle. La console compte **un client** et **deux sessions techniques**, à partir des identités de certificat réellement admises. RDC-07 est resté en version 0.6.1 et est Connected à la clôture.

## Fonctionnement livré

- Statut et compteurs lus dans l'état réel du relais : trames/octets reçus, décisions de transfert, rejets, limitations et mouvements MAC. Les compteurs sont des chaînes u64, sans arrondi JavaScript ; leur origine et leur remise à zéro au redémarrage du moteur sont explicites. Ils ne sont pas présentés comme une mesure de débit ou une preuve de livraison applicative.
- Tableau des ports et sessions ; identification rdc-07 par correspondance entre le certificat admis et les associations protégées. La passerelle est identifiée séparément. Si cette correspondance ne peut pas être établie, le nombre de clients reste inconnu.
- Déconnexion d'une session cliente depuis le formulaire administrateur, avec motif, CSRF, clé d'idempotence et génération exacte. Une ancienne demande ne peut pas fermer une nouvelle session. Le bouton de la passerelle est désactivé dans la console.
- Profils et affectations réseau existants toujours éditables dans **Politiques → Accès aux réseaux**. Le raccordement n'a pas modifié leurs droits.
- Suppression du libellé visible Préproduction pour cette instance ; le nom présenté est Kermaria VPN. Les identifiants de compatibilité internes sont conservés. Les vrais modes de simulation de laboratoire ne sont pas présentés comme de la production.

Les commandes de création/suppression de hubs, d'enrôlement moteur et de sélection de fournisseurs ne sont pas exposées par l'interface interne active de ce lot. Leurs permissions ne sont pas annoncées dans les capacités de cette instance. Les fonctions non développées restent indisponibles.

## Raccordement et sécurité

L'API n'avait auparavant aucun EnginePort ni jeton de liaison configuré. Le binaire Rust actif n'ouvrait pas son interface de statut. Le raccordement réutilise les contrôles existants et les sessions du même processus qui traite QUIC ; aucun moteur de remplacement, fixture ou lecture de simples états SCM n'est utilisé comme source de connexion.

Le relais expose uniquement sur **127.0.0.1:5192** cinq routes internes : statut, inventaire des protocoles, sessions effectives, cibles de sessions et déconnexion. Un jeton sert à la lecture et un autre au contrôle. Ils sont générés et conservés sur SRV-25 sous ACL SYSTEM/Administrateurs, sans export dans Git, les captures ou les preuves publiques. L'organisation est vérifiée à chaque route. Le nouveau journal administratif est durable et protégé ; les journaux de politique et clés anti-rejeu existants n'ont pas été réinitialisés.

Le mode interne du relais est ACTIVE_CANDIDATE, accepté seulement quand l'API est explicitement configurée pour ce type de moteur. L'API normalise son enveloppe publique de compatibilité. Les autres modes ne sont pas acceptés implicitement. Le mode LAB_ONLY antérieur reste séparé et testé.

La console conserve HTTPS et l'authentification Windows des Admins du domaine. Aucune ouverture de pare-feu, modification de VLAN/GPO, nouvelle CA, nouvelle émission de certificat ou export de clé privée n'a été effectué. Les clés serveur/client, la politique signée et sa clé publique ont été comparées avant/après et sont conservées.

## Versions et validation

Sources du raccordement : **1195b85b** ; correction des motifs UTF-8 : **90a68acb**. Le relais et son wrapper sont publiés en 0.6.2, l'API et les assets finaux en 0.6.3. Le client RDC-07 n'a pas été réinstallé.

Vérifications locales : tests Rust des routes actives et legacy, séparation des jetons/organisations, absence des routes hors périmètre et rejeu de déconnexion ; test de configuration tout-ou-rien ; compilation Release Windows. Suites API et Web réussies, dont 49 tests Web et la compatibilité du motif de déconnexion Unicode transmis en JSON. Le compilateur C nécessaire au build Rust a été remis dans un répertoire de développement isolé, sans installation système ni modification globale du PATH ; l'archive a été vérifiée contre le SHA-256 publié par la release officielle LLVM-MinGW.

Le nouveau binaire a vérifié en lecture seule le provisionnement réel avant bascule. Le déploiement a conservé les anciens modules et configurations. Le relais, l'API et la passerelle sont Running. Après le bref arrêt nécessaire, RDC-07 est revenu Connected ; aucun nouveau cycle de qualification VPN n'a été lancé.

La validation Playwright a utilisé la **véritable URL** https://kermaria-srv-25.home.bzh:5090/, avec la connexion Windows du compte autorisé, sans faux backend et sans mémoriser les cookies d'administration. Le plugin Browser n'était pas disponible ; l'accès natif a été conservé selon la préférence utilisateur. Page et titre vérifiés, tableau de bord non vide, capture visuelle inspectée, aucune exception JavaScript. Le 401 initial correspond à la restauration d'une session absente ; le 409 suivant est le refus volontaire attendu de la cible périmée.

Le formulaire de déconnexion de RDC-07 a été ouvert puis annulé. Une requête administrative avec un motif français et une génération volontairement inexistante a ensuite rendu **409** ; la génération de la session réelle est restée identique. Cela valide le raccordement et le garde-fou de ciblage sans couper l'utilisateur. Une déconnexion volontaire de la session réelle n'a pas été exécutée ; sa fermeture et son rejeu sont couverts par les tests Rust locaux. Le bouton de la passerelle est désactivé et la page des profils réseau est accessible.

La première vérification du motif français avait rendu 400 avant l'API, car les caractères accentués étaient envoyés dans un en-tête. Le correctif final utilise le corps JSON UTF-8 et conserve la compatibilité de l'ancien en-tête pour les appels existants. L'erreur et sa preuve sont conservées ; le relais n'a pas été redémarré pour ce correctif API/Web.

## Preuves et retour

Racine des preuves : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\engine-admin-20261109`.

Fichiers principaux : `deployment-result.json`, `native-engine-status.json`, `patch-deployment.json`, `browser-header-failure.json`, `browser-native.json`, `dashboard-native.png`, `policies-native.png`, `rdc-final-state.json`, `result.json`, manifestes et signatures des paquets.

Les sauvegardes et paramètres privés sont sur SRV-25 dans `C:\KermariaQualification\EngineAdmin062-20261109`, sous ACL privilégiées ; ils peuvent contenir des secrets et ne doivent pas être copiés dans les preuves publiques. La configuration locale de liaison est sous `C:\ProgramData\KermariaVPN\EngineAdministration`. Les modules précédents sont conservés. Le retour consiste à arrêter la passerelle et le relais, restaurer les pointeurs de modules et configurations compatibles, puis redémarrer dans l'ordre prévu ; ne pas remettre à zéro ni restaurer une ancienne valeur des journaux anti-rejeu. Aucun retour arrière n'a été nécessaire.
