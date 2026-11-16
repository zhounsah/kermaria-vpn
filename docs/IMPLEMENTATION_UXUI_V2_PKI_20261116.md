# Implémentation UX/UI v2 et PKI — 16 novembre 2026

La spécification `Kermaria_VPN_UXUI_V2_PKI.md` est implémentée dans la racine officielle sur `main`, commit source **f0926f2c264ecf64afe0f1780e5c4610382d8666**. Aucun déploiement, aucune installation MSI, aucun essai navigateur et aucune suite de tests n’ont été exécutés, conformément à la mission.

Les MSI sont livrés dans `Releases/Kermaria-VPN-UXUI-V2-20261116/`, avec `release-manifest.json` et `SHA256SUMS.txt`. Ils sont des **candidats internes**, sans qualification de production ni signature commerciale neutre. Le client conserve la version 1.0.0 imposée par sa chaîne de packaging ; ce lot ne réalise pas de refonte WPF et ne transforme pas son MSI en mécanisme de mise à niveau implicite d’une instance existante.

| Livrable | Octets | SHA-256 |
|---|---:|---|
| Kermaria-VPN-Server-1.0.9-x64.msi | 130240512 | A42F8F948C5DC83DC57DD3960E746CD379C21E4448ABFD9E57748C8770EC52D1 |
| Kermaria-VPN-Client-1.0.0-x64.msi | 104574976 | 7B4A46DC761C3CC414C3024449624119FEC495DE60CC205A527C80D1B4586249 |

L’état Authenticode de chaque copie livrée a été observé **Valid** sur la machine de construction. Le moteur Rust, l’API, la console Web et le setup serveur sont reconstruits depuis le commit source. Les composants host/CRL inchangés proviennent du ZIP signé épinglé au commit `618d912a13cdcc016d5f0debfa2594676d47d25e`, conformément au script MSI existant ; cette provenance distincte figure dans le manifeste du lot.

## Comportements implémentés

- Navigation : Vue d’ensemble, Réseaux VPN, Utilisateurs et accès, Connexions, Connexions entrantes, Certificats et sécurité, Journaux, Paramètres.
- Français par défaut, anglais disponible et préférence persistante ; fournisseur de langue partagé avec l’entrée de développement, sans intégrer celle-ci au bundle commercial.
- Nouveaux IDs opaques générés avec `crypto.randomUUID()`, validation de forme, contrôle d’unicité et reprises bornées ; noms lisibles séparés des références. Les objets existants gardent leur ID et leurs champs supplémentaires. Un ancien réseau sans nom reste modifiable sans obligation de le renommer. Les sélecteurs et confirmations de suppression désambiguïsent les homonymes.
- Contrat rétrocompatible en lecture avec noms facultatifs de réseaux, pools et connexions entrantes et descriptions facultatives d’ACL. Les valeurs absentes ne sont pas sérialisées dans les anciennes révisions.
- Formulaires guidés, paramètres simples modifiables par contrôles structurés, modèles ACL explicitement sélectionnés et portée affichée avant application. Distinction entre appliquer au brouillon et enregistrer sur le serveur. Conflits de révision, audit et confirmations sensibles préservés.
- PKI : méthodes AD CS, import PFX/PEM, ACME et paramètres avancés présentés avec leurs limites réelles. Les opérations non raccordées restent désactivées. Un certificat lu dans le profil n’est pas annoncé comme le certificat effectivement présenté en TLS ; la lecture d’une CRL n’atteste ni sa signature ni son actualité.
- Connexions : lecture des sessions réelles par réseau via l’API existante. Sélection explicite, vérification du contrat, invalidation des résultats tardifs, état indisponible distinct d’une liste vide. Aucune connexion n’est déduite de la configuration ou d’un service démarré.
- Catalogue issu des implémentations réellement enregistrées. Un parcours explicite d’inspection de manifeste permet d’obtenir l’identité réelle d’un module signé avant sa déclaration. Il utilise les contrôles existants d’ancrages, signatures, empreintes et contrat SDK, construit le code approuvé après confirmation, puis le libère sans appeler `StartAsync`. Une intention durable liée à l’acteur, au motif, à la révision et au SHA-256 du manifeste précède le chargement ; le résultat ou l’échec et l’état de nettoyage sont consignés séparément. Une intention sans résultat signifie résultat inconnu. Aucun objet ni activation n’est créé par cette inspection.
- Installation vierge inchangée : les formulaires et modèles ne créent ni n’activent automatiquement de hub, identité, ACL, route, pool, transport, certificat ou module.

## Validation réalisée, sans tests

- `npm run build` : TypeScript et Vite réussis ; le bundle commercial contient l’entrée réelle uniquement.
- `dotnet build server/control-api/Kermaria.CommercialHost/CommercialHost.csproj -c Release --artifacts-path ... -p:UseSharedCompilation=false` : 0 avertissement, 0 erreur.
- Compilation Rust release, publications .NET autonomes client/serveur, compilation WiX et signature des MSI : réussies.
- `git diff --check` : sans erreur ; revue statique des diffs et corrections de ses constats. Les preuves de compilation et de revue ne constituent pas des essais d’utilisation.
- Décompilation/extraction hors ligne des MSI et comparaison SHA-256 de **1505/1505 fichiers serveur** et **1110/1110 fichiers client** avec les sources de packaging : aucun fichier manquant ni écart.
- Inspection des tables MSI : service serveur et quatre services client en démarrage manuel (`StartType=3`), updater client désactivé (`StartType=4`). Les événements `ServiceControl=162` ne demandent pas de démarrage de service. Aucun MSI n’a été lancé.
- `-SkipTests` a été ajouté au script client, désactivé par défaut et utilisé pour ce lot uniquement. Il omet les suites de tests MSI ; il conserve les contrôles de source, versions, signatures, SDK, empreintes et neutralité. Les métadonnées indiquent `testsPerformed=false` et `NO_GO`.

Le premier lancement de compilation Web a échoué parce que le PATH hérité dépassait la limite du shell Windows ; le PATH a été limité au processus de construction. La première compilation Rust MSI a ensuite signalé `dlltool.exe` absent de ce PATH : l’outillage MinGW déjà installé a été réintroduit dans le PATH du processus, puis la fabrication serveur a réussi. Les journaux des deux tentatives sont conservés.

Les preuves sont dans `docs/evidence/uxui-v2-pki-20261116/`. La cartographie Graphify archivée couvre le périmètre Web/configuration inspecté, et ne prétend pas qualifier le moteur ou l’ensemble de l’infrastructure.

## Limite de signature et neutralité

L’audit connu du client **avant signature** passe sur 1110 fichiers, sans détection. L’audit brut du payload serveur **signé** reste **FAIL : 34 détections sur 1505 fichiers**. L’analyse des positions de chaque occurrence montre qu’elles se trouvent exclusivement dans les tables de certificats Authenticode ou dans la signature CMS détachée : aucune occurrence détectée n’appartient au contenu applicatif hors de ces blocs. Les signatures et octets livrés n’ont pas été modifiés pour masquer ces résultats.

La chaîne de signature interne existante porte donc encore des références d’environnement. Ces MSI ne satisfont pas une affirmation de neutralité commerciale intégrale des artefacts signés. Une chaîne de signature commerciale neutre et ses moyens de signature autorisés seront nécessaires pour une distribution publique conforme à cette exigence. Aucun nouveau certificat de signature ni ancrage de confiance n’a été créé ou installé pour ce lot.

Les interactions UI, droits et révisions en exécution, import/renouvellement PKI, compatibilité de downgrade, cycle de vie MSI, TLS natif et trafic VPN n’ont pas été essayés. Leur comportement n’est pas qualifié par les compilations ou inspections ci-dessus.

## Préparer un retour vers un ancien lecteur de configuration

L’ancien lecteur refuse les champs inconnus ; un simple remplacement du binaire après l’ajout de noms n’est donc pas suffisant. La nouvelle API propose une préparation explicite, sans modifier le fichier actif :

1. Geler toutes les écritures administratives et conserver ce gel jusqu’à l’arrêt des services. Lire la révision courante.
2. Sous une session administrateur existante, appeler `POST /api/v1/configuration/export-legacy`, avec `If-Match` égal à cette révision, `X-Change-Reason` contenant le motif encodé par `encodeURIComponent` et `X-Change-Reason-Encoding: uri-component`.
3. L’API écrit un sous-répertoire privé `legacy-export-r...` dans le stockage configuré. Le fichier `READY.json` n’est publié qu’après l’historique complet et son reçu protégés. Un export sans ce marqueur est incomplet et ne doit pas être utilisé.
4. Avant toute substitution, arrêter les services, conserver une sauvegarde cohérente de l’état courant, vérifier que la révision n’a pas changé et comparer le SHA-256 du fichier exporté au reçu. Installer l’export de même révision comme historique seulement dans le cadre de ce retour arrière explicite ; ne pas restaurer les identités, ancrages, listes de révocation ou journaux anti-rejeu à une date ancienne.
5. Vérifier le chargement par l’ancien lecteur avant la reprise du service. En cas d’échec, conserver les services arrêtés et revenir au binaire et au fichier archivés.

L’export conserve toutes les révisions, décisions et références mais retire les nouveaux noms/descriptions de chacune d’elles : ces informations de présentation sont perdues dans l’export, et restent dans l’historique courant archivé. Aucun retour arrière n’a été exécuté pendant la mission.

Les modifications locales préexistantes de `backlog/LOTS_CODEX.md` et `docs/ETAT_IMPLEMENTATION.md` sont conservées, avec comparaison à la sauvegarde initiale. Les autres fichiers préexistants non suivis ne sont pas intégrés au commit produit. Aucun worktree supplémentaire ni aucune branche n’a été créé.

## Nettoyage du lot

Les MSI livrés et les preuves uniques ont été vérifiés avant la fin du lot. La suppression récursive des seuls répertoires temporaires de ce lot a été rejetée par la revue automatique d’approbation avec le motif `blocked by policy`, avant exécution de la commande. Aucun autre canal ni reformulation de suppression n’a été utilisé. Les répertoires restent présents ; leur inventaire et leurs tailles logiques figurent dans `cleanup-blocked.json`. Aucun espace libéré n’est revendiqué. Les caches de dépendances réutilisés, anciens builds, anciennes Releases et fichiers utilisateur sont conservés.
