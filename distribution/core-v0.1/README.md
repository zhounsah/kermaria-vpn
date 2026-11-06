# Kermaria VPN Core V0.1 — préparation de composants Windows DEV

**LAB_ONLY — non installable, non qualifié.** Cette procédure construit deux dossiers de composants sur Windows x64. Elle n'installe aucun logiciel et ne modifie aucune VM, service, carte, route ou configuration réseau. Elle ne fournit ni pilote NDIS, ni signature de pilote, ni installateur, ni certificats, ni profil, ni configuration initiale automatisée. Le cycle VPN Windows et le trafic Ethernet ne sont pas démontrés par ces paquets. Ne pas les présenter comme un GO LAB pour un tunnel ou comme une version de production.

Le serveur contient le moteur `kvp-server-lab.exe`, l'API ASP.NET et les fichiers statiques Web. Le client contient l'agent et la publication WPF complète. Les dossiers sont indépendants. L'API et la console Web sont des prototypes LAB_ONLY ; l'API ne sert pas automatiquement le bundle Web et la configuration de l'origine des appels doit être qualifiée séparément. Les autres protocoles et fonctions avancées ne sont pas qualifiés par ce packaging. La gestion des licences et le droit de redistribution restent à examiner.

## Prérequis de construction

Windows x64, Git avec `git.exe`, `tar.exe`, Rust et Cargo pour Windows avec une chaîne de compilation et l'éditeur de liens compatibles, SDK .NET 10, Node.js 24 ou plus et npm. Les dépendances doivent être accessibles : Cargo utilise `Cargo.lock` avec `--locked`, npm utilise `package-lock.json` avec `npm ci` et .NET effectue sa restauration habituelle. Les versions effectives figurent dans chaque manifeste. Pour la chaîne GNU llvm-mingw déjà documentée dans `docs/BUILD_WINDOWS.md`, ajouter son dossier `bin` au PATH et définir `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang` et `RUSTFLAGS=-C link-self-contained=yes` dans le processus de construction. Les builds peuvent accéder aux registres de dépendances ; employer un environnement de construction autorisé et exempt de variables ou fichiers secrets. La procédure ne crée pas de certificats et ne copie aucune configuration, clé, jeton, journal ni pilote dans les paquets. Elle n'effectue pas de scan exhaustif des dépendances ou des binaires à la recherche de secrets.

## Construire

Depuis le worktree Git contenant ce dossier, créer au préalable un dossier parent de sortie **hors du dépôt**, puis choisir une destination absolue encore inexistante :

```powershell
.\distribution\core-v0.1\Build-Packages.ps1 -OutputDirectory 'C:\LAB_ONLY\builds\core-v01-run01'
```

Le script prend une archive Git du commit `HEAD` : les modifications non commitées et les fichiers non suivis ne sont pas intégrés. Il construit dans `work` sous la destination, puis crée `serveur` et `client` par liste de types de fichiers autorisés et vérifie les deux manifestes. Il s'arrête si une étape échoue ; un dossier de sortie partiel peut alors subsister. Choisir un nouveau dossier pour une nouvelle tentative. `work` est un espace de construction potentiellement volumineux, qui peut contenir les dépendances et leurs fichiers intermédiaires : **ne distribuer que `serveur` et `client` après inspection**.

Les versions des outils sont enregistrées mais ne sont pas imposées à la révision près ; les outils, chemins, dépendances externes et horodatages peuvent influer sur les binaires. La procédure rend les entrées et les étapes traçables ; elle ne garantit pas des octets identiques entre deux machines. Pour comparer deux constructions, utiliser le même commit, les mêmes versions d'outils et comparer les manifestes.

## Vérifier

```powershell
.\distribution\core-v0.1\Verify-Package.ps1 -PackageDirectory 'C:\LAB_ONLY\builds\core-v01-run01\serveur'
.\distribution\core-v0.1\Verify-Package.ps1 -PackageDirectory 'C:\LAB_ONLY\builds\core-v01-run01\client'
```

`manifest.json` liste les tailles et empreintes SHA-256 des fichiers, le commit et les versions des outils. Le vérificateur refuse les fichiers manquants, ajoutés ou modifiés, les liens, chemins invalides et composants indispensables absents. Il ne signe pas le manifeste : un tiers capable de modifier le paquet peut également modifier le manifeste. Pour authentifier la provenance, transmettre et comparer les empreintes du manifeste par un canal de confiance distinct. Une vérification réussie établit seulement la cohérence du contenu et ne prouve ni signature Windows ni fonctionnement.

Les projets .NET sont publiés pour `win-x64` avec runtime partagé : les runtimes .NET 10, .NET Desktop 10 et ASP.NET Core 10 compatibles doivent être présents sur la machine cible. Leur présence, le lancement de ces composants et les paramètres d'exploitation restent à vérifier dans un laboratoire isolé. Les instructions API et moteur de la source figée donnent les paramètres LAB_ONLY ; les secrets doivent être provisionnés séparément par une voie autorisée. Ne pas ajouter de secrets au paquet.

Pour une livraison installable et un GO LAB du tunnel, il faut notamment un pilote de la source exacte, construit et signé selon la politique du laboratoire, une admission et un chemin NDIS qualifiés, un mécanisme d'installation/retour arrière et la preuve du cycle réel sur deux VM. Les prérequis de production incluent notamment les qualifications Windows Server, signature, Secure Boot/HVCI, sécurité et exploitation ; ils ne sont pas établis ici.
