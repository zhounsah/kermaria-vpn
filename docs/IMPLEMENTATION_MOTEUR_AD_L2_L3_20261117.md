# Moteur commercial, authentification AD et choix client L2/L3 — 17 novembre 2026

Implémentation sur la racine officielle, branche `main`, commit produit **407b3005357cb84e308db4656830cda5e13f1bf2**. La mission autorise code, compilations et inspection des MSI, mais exclut les tests et tout déploiement en production. Aucun MSI, service moteur, échange AD ou tunnel n’a été lancé pour qualifier ce lot.

Les nouveaux MSI sont dans `Releases/Kermaria-VPN-Engine-AD-20261117/` :

| Paquet | Octets | SHA-256 |
|---|---:|---|
| Kermaria-VPN-Server-1.0.10-x64.msi | 130560000 | E893A7DDF5461604D2DEBBB08BB9ABCCA48952A6A1AB7909D1D9FB275772B591 |
| Kermaria-VPN-Client-1.0.1-x64.msi | 104599552 | 5C382FFBC75382DB7F1FF9C87C9D8D09DE0AFCC8F6D85B0DE10E46F581EEA2C3 |

## Lacune d’installation corrigée dans le code livré

Le MSI installe toujours la console de gestion en configuration vierge. L’absence du moteur donne maintenant accès à **Configurer ou installer le moteur VPN** au lieu de se limiter au raccordement d’un service préexistant.

Le parcours est explicite :

1. L’administrateur crée ses propres organisations et réseaux. Le formulaire des nouveaux hubs ne lui impose plus une couche ; le choix L2/L3 est effectué par le client lors de la connexion, sous réserve des droits signés du mode demandé. Les IDs existants restent conservés.
2. Il enregistre son serveur LDAPS, son port, son domaine et sa base de recherche pour l’organisation. Aucun compte AD ou mot de passe n’est stocké dans cette configuration et le produit n’effectue aucune jonction automatique au domaine.
3. Il fournit l’adresse et les ports d’écoute, un certificat serveur public DER/CER correspondant à une clé CNG existante dans le magasin machine, ainsi que sa politique signée, son autorité et ses empreintes de confiance. Aucune autorité, clé privée de certificat ou autorisation métier n’est fabriquée.
4. **Préparer et enregistrer** crée uniquement les fichiers d’exploitation sélectionnés : configuration, écouteur demandé, clé de journal de 32 octets, journaux initialement vides et jetons distincts de lecture/contrôle, dans un répertoire privé. Un identifiant d’opération permet de reprendre une préparation identique ; aucun fichier existant n’est tronqué.
5. **Vérifier la préparation**, puis **Installer le service arrêté**, valident les matériaux et le paquet signé. L’installation crée `KermariaVpnServerEngine` sous LocalSystem, en démarrage manuel, avec un marqueur de propriété et des empreintes. Elle ne remplace pas un service ou des fichiers déjà présents sans attribution.
6. **Démarrer le moteur** est une action séparée. Le host vérifie le manifeste, le binaire et la configuration, puis lance l’entrée commerciale. Celle-ci initialise la politique, l’identité CNG, TLS, contrôle et observation avant son événement READY. Une sonde authentifiée distincte de l’état SCM peut ensuite raccorder la console aux sessions. Arrêt et retrait du service attribué sont disponibles avec contrôle de propriété. La réouverture de l’assistant relit l’état réel.

Le binaire possède un mode `COMMERCIAL` distinct des anciens profils `ACTIVE_CANDIDATE` et de leur garde historique à reçu. Le nouveau parcours repose sur l’autorisation explicite de l’administrateur local et sur le paquet signé ; il ne contourne pas le garde historique. Les politiques signées et leurs contrôles de confiance, de temps, de révocation et d’anti-rejeu restent nécessaires à l’admission. Les composants moteur, host, API, Web et setup sont reconstruits depuis ce commit. Seuls les composants CRL/guard inchangés restent issus du ZIP signé épinglé au commit `618d912a13cdcc016d5f0debfa2594676d47d25e`.

## Authentification et couche réseau

Le client réel propose le mode L2/L3 et collecte les identifiants pour les profils `DirectoryPassword`. Le mot de passe reste éphémère ; l’IPC local le protège par DPAPI et la transmission réseau utilise TLS 1.3 KVP4. Aucun mot de passe n’est enregistré dans le profil ou passé sur une ligne de commande. Une garantie d’effacement intégral des chaînes managées en mémoire n’est pas revendiquée.

Le broker AD effectue un bind utilisateur LDAPS avec la validation TLS du système, sans callback permissif, puis recherche le compte et son `objectSid`. Les referrals sont désactivés, les délais et le nombre d’appels natifs sont bornés, et les tentatives sont limitées. La réussite AD ne vaut pas autorisation : le runtime exige ensuite un **SubjectBinding signé** correspondant au SID, à l’organisation, au hub et à la couche demandée. Le SID n’est pas transformé en faux certificat. Les sessions AD sont signalées comme `admitted`, avec SID et couche ; les anciennes réponses de sessions à certificat conservent leur ancien contrat.

Le canal moteur–broker est un pipe Windows nommé protégé, pas un endpoint HTTP recevant des mots de passe. Avant tout envoi, le moteur vérifie notamment PID du service SCM de gestion, LocalSystem, chemin attendu, empreinte, signature et ACL. Le serveur du pipe vérifie à son tour l’identité du processus moteur avant lecture. Les instances d’écoute sont maintenues pour éviter une fenêtre de préemption du nom pendant l’attente. Les hypothèses sont explicites : MSI signé, provisionnement protégé avant démarrage SCM, administrateurs locaux et SYSTEM fiables. Il ne s’agit pas d’une attestation cryptographique des pages déjà mappées.

**Un fournisseur PKI et un certificat client sont facultatifs.** Le mode commercial fonctionne par identifiants AD sans certificat client. Si l’administrateur active l’option supplémentaire CA/CRL cliente, le handshake exige alors un certificat client et vérifie sa révocation ; AD et la politique SID restent requis. Le certificat du **serveur TLS** et sa validation par le client restent nécessaires pour protéger les identifiants. Le mode historique KVP3 à certificat seul est conservé dans son parcours distinct ; il n’est pas annoncé comme méthode d’accès au nouveau parcours KVP4 AD.

## Validation effectuée, sans tests

- `npm run build` : TypeScript et Vite compilés.
- `dotnet build` sur `CommercialHost`, `ProductionHost`, le client WPF réel et son superviseur : compilations réussies, sans avertissement ni erreur sur les vérifications finales rapportées.
- `cargo check -p kvp-server --bin kvp-server-production`, puis compilation release du packaging : réussis.
- Revue statique indépendante des diffs, dont nouveaux fichiers : aucun P1/P2 confirmé restant après correctifs. La rétention des nonces ci-dessous est une décision explicite, pas une preuve de tenue en charge.
- Compilation WiX et signature des MSI : réussies ; Authenticode observé `Valid` sur les copies livrées.
- Décompilation et comparaison SHA-256 de **1506/1506 fichiers serveur** et **1110/1110 fichiers client** : aucun fichier manquant ni différence.
- Le packaging client utilise `-SkipTests` et son manifeste indique `testsPerformed=false`. Aucun test automatique, manuel dans un navigateur, essai MSI ou VPN n’a été exécuté.
- Cartographie Graphify structurelle du périmètre touché : 282 fichiers, 6057 nœuds, 17643 relations. Elle est archivée compressée ; elle n’atteste aucune exécution.

Les preuves sont archivées dans `docs/evidence/engine-ad-20261117/`. Les changements locaux préexistants de `backlog/LOTS_CODEX.md` et `docs/ETAT_IMPLEMENTATION.md` sont inchangés : le patch initial et final possède le même SHA-256 `BFC4A037F1B81EA446C58D402CB5C103D33A7FAEA78967A36BDFA779533DC893`. Les autres fichiers préexistants non suivis restent hors du commit produit.

## Limites concrètes de ce livrable

- **Aucune qualification native ou de bout en bout.** Installation Windows, clé CNG réellement utilisable, AD réel, tunnel L2/L3, révocation, reconnexion et HA restent non essayés conformément à la mission. Un service Running, READY ou une session admitted ne prouvent pas le trafic du client.
- **L2 conditionnel au matériel logiciel installé.** Le chemin client utilise un miniport Ethernet Kermaria existant et compatible, explicitement sélectionné. Le MSI n’installe pas automatiquement un pilote KVD2 ni une interface métier. Carte absente, MAC non conforme ou fonctions de pilote manquantes entraînent un refus réel ; Wintun n’est pas présenté comme adaptateur L2.
- **Droits réseau dynamiques AD non raccordés au contrat v1 à certificat.** Une session AD refuse `NetworkAccessEndpoint` v1, même si un certificat client optionnel existe. Le chemin L3 statique du profil et le routeur signé restent distincts ; DNS/routes dynamiques via ce fournisseur, WSS KVP4 et intégration aux adaptateurs administrés ne sont pas revendiqués.
- **Cache anti-rejeu strict et borné.** Les 16384 nonces sont conservés jusqu’au redémarrage du processus, sans purge au changement de politique. La saturation refuse les nouvelles admissions et exige un redémarrage contrôlé ; aucune persistance du cache au-delà du processus n’est revendiquée. TLS 1.3 n’utilise ni reprise ni 0-RTT dans ce parcours.
- **Identifiants historiques.** Les organisations incompatibles avec le contrat actuel d’admission (plus de 64 caractères ou caractères non pris en charge) sont refusées avant les écritures de préparation, sans renommage automatique. Un export vers un ancien lecteur refuse aussi les configurations dont les sémantiques client-selected/PKI facultative ne peuvent pas être préservées.
- **Signature interne.** L’audit connu du client avant signature passe sur 1110 fichiers. L’audit brut du payload serveur signé reste FAIL, avec 34 détections sur 1506 fichiers ; l’analyse des positions confine toutes les occurrences aux tables de certificats Authenticode ou au CMS détaché. Les signatures portent toujours des références de la PKI interne. Une neutralité commerciale intégrale des artefacts signés et une qualification de production ne sont pas acquises.
- **Sorties temporaires conservées.** Aucun nouvel essai de suppression récursive n’a été fait après le refus de nettoyage déjà reçu dans cette conversation. Les caches et sorties de construction restent dans les répertoires identifiés sous `.codex` ; les MSI et preuves uniques sont conservés dans `Releases/` et `docs/evidence/`.
