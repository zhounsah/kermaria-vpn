# Kermaria VPN Core V0.1 RC1 — composants Windows DEV

**LAB_ONLY — VPN non installable, non qualifié.** Cette procédure construit deux dossiers de composants sur Windows x64. Les scripts ci-dessous peuvent copier ces composants dans une VM de laboratoire vérifiée et enregistrer l'agent client en service SCM manuel. Ils ne fournissent ni pilote NDIS, ni signature de pilote, ni certificats, ni profil, ni configuration initiale automatisée. Le cycle VPN Windows et le trafic Ethernet ne sont pas démontrés par ces paquets. Ne pas les présenter comme un GO LAB pour un tunnel ou comme une version de production.

La livraison `v0.1.0-rc.1` produit `Kermaria-Core-Server-v0.1.0-rc.1`, `Kermaria-Core-Client-Windows-v0.1.0-rc.1` et un `release-manifest.json` liant les empreintes des deux manifestes. Chaque paquet contient cette notice et les scripts `install/*.ps1`. Le commit source exact est inscrit dans les trois manifestes. Une archive ou un répertoire renommé doit conserver le nom interne du paquet pour que la vérification RC1 réussisse.

Le serveur contient le moteur `kvp-server-lab.exe`, l'API ASP.NET et les fichiers statiques Web. Le client contient l'agent et la publication WPF complète. Les dossiers sont indépendants. L'API et la console Web sont des prototypes LAB_ONLY ; l'API ne sert pas automatiquement le bundle Web et la configuration de l'origine des appels doit être qualifiée séparément. Les autres protocoles et fonctions avancées ne sont pas qualifiés par ce packaging. La gestion des licences et le droit de redistribution restent à examiner.

## Prérequis de construction

Le paquet serveur inclut également `kvp-crl-host-lab.exe`, `tools/prepare_server_csr.py` et `tools/run_encrypted_server.py` ; le paquet client inclut `Kermaria.PilotCli.Lab.exe`. Les deux outils serveur exigent Python 3 et `cryptography` sur la VM serveur. Le manifeste du paquet couvre aussi ces scripts.

Windows x64, Git avec `git.exe`, `tar.exe`, Rust et Cargo pour Windows avec une chaîne de compilation et l'éditeur de liens compatibles, SDK .NET 10, Node.js 24 ou plus et npm. Les dépendances doivent être accessibles : Cargo utilise `Cargo.lock` avec `--locked`, npm utilise `package-lock.json` avec `npm ci` et .NET effectue sa restauration habituelle. Les versions effectives figurent dans chaque manifeste. Pour la chaîne GNU llvm-mingw déjà documentée dans `docs/BUILD_WINDOWS.md`, ajouter son dossier `bin` au PATH et définir `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang` et `RUSTFLAGS=-C link-self-contained=yes` dans le processus de construction. Les builds peuvent accéder aux registres de dépendances ; employer un environnement de construction autorisé et exempt de variables ou fichiers secrets. La procédure ne crée pas de certificats et ne copie aucune configuration, clé, jeton, journal ni pilote dans les paquets. Elle n'effectue pas de scan exhaustif des dépendances ou des binaires à la recherche de secrets.

## Construire

Le paquet Core actuel inclut `kvp-crl-host-lab.exe` avec le moteur serveur et `Kermaria.PilotCli.Lab.exe` avec l'agent et WPF. Le vérificateur exige ces deux exécutables ; leurs présences dans un paquet ne prouvent ni service CRL actif ni commande IPC réussie.

Depuis le worktree Git contenant ce dossier, créer au préalable un dossier parent de sortie **hors du dépôt**, puis choisir une destination absolue encore inexistante :

```powershell
.\distribution\core-v0.1\Build-Packages.ps1 -OutputDirectory 'C:\LAB_ONLY\builds\core-v01-run01'
```

Le script prend une archive Git du commit `HEAD` : les modifications non commitées et les fichiers non suivis ne sont pas intégrés. Il construit dans `work` sous la destination, puis crée les deux dossiers RC1 nommés ci-dessus par liste de types de fichiers autorisés et vérifie les deux manifestes et leur cohérence croisée. Il s'arrête si une étape échoue ; un dossier de sortie partiel peut alors subsister. Choisir un nouveau dossier pour une nouvelle tentative. `work` est un espace de construction potentiellement volumineux, qui peut contenir les dépendances et leurs fichiers intermédiaires : **ne distribuer que les deux dossiers RC1 et le manifeste de livraison après inspection**.

Les versions des outils sont enregistrées mais ne sont pas imposées à la révision près ; les outils, chemins, dépendances externes et horodatages peuvent influer sur les binaires. La procédure rend les entrées et les étapes traçables ; elle ne garantit pas des octets identiques entre deux machines. Pour comparer deux constructions, utiliser le même commit, les mêmes versions d'outils et comparer les manifestes.

## Vérifier

```powershell
.\distribution\core-v0.1\Verify-Release.ps1 -ReleaseDirectory 'C:\LAB_ONLY\builds\core-v01-run01'
```

`manifest.json` liste les tailles et empreintes SHA-256 des fichiers, le commit et les versions des outils. Le vérificateur refuse les fichiers manquants, ajoutés ou modifiés, les liens, chemins invalides et composants indispensables absents. Il ne signe pas le manifeste : un tiers capable de modifier le paquet peut également modifier le manifeste. Pour authentifier la provenance, transmettre et comparer les empreintes du manifeste par un canal de confiance distinct. Une vérification réussie établit seulement la cohérence du contenu et ne prouve ni signature Windows ni fonctionnement.

Dans un paquet isolé, exécuter `install\Verify-Package.ps1 -PackageDirectory <chemin-du-paquet>` et comparer le SHA-256 de son `manifest.json` avec l'empreinte transmise séparément. Le contrôle croisé des deux paquets exige `Verify-Release.ps1` depuis le dépôt et le fichier `release-manifest.json` livré avec eux.

Les projets .NET sont publiés pour `win-x64` avec runtime partagé : les runtimes .NET 10, .NET Desktop 10 et ASP.NET Core 10 compatibles doivent être présents sur la machine cible. Leur présence, le lancement de ces composants et les paramètres d'exploitation restent à vérifier dans un laboratoire isolé. Les instructions API et moteur de la source figée donnent les paramètres LAB_ONLY ; les secrets doivent être provisionnés séparément par une voie autorisée. Ne pas ajouter de secrets au paquet.

## Copier ou retirer les composants dans une VM LAB_ONLY

Après émission légitime d'une identité serveur dont le SAN contient les deux adresses privées, le lanceur permet d'utiliser une **clé RSA 3072 PKCS#8 chiffrée** sans écrire sa version déchiffrée sur disque. Il vérifie les empreintes fournies pour le certificat, la CA et le fichier chiffré, leur correspondance cryptographique, la validité du certificat, deux écoutes sur des segments `198.18.0.0/15` distincts et la présence de la CRL client. Il lit le mot de passe sans écho et transmet le DER seulement au stdin du moteur. Les variables `KVPN_LAB_POLICY_*`, `KVPN_LAB_REQUIRE_CLIENT_CRL=LAB_ONLY` et `KVPN_LAB_CLIENT_CRL` doivent être provisionnées sur la VM par la procédure LAB autorisée. Le binaire accepte encore le chemin historique d'une clé DER en fichier ; ce chemin n'est pas celui du lanceur chiffré.

Sur la VM serveur DEV isolée, créer d'abord un répertoire privé avec ACL administrateur/SYSTEM vérifiées et deux chemins de sortie inexistants. `prepare_server_csr.py` génère la clé **chiffrée** et le CSR public correspondant, avec SAN DNS et les deux IP privées. Il n'émet pas le certificat ni la CA. Transmettre uniquement le CSR public et son empreinte à l'autorité LAB autorisée ; vérifier ensuite que le DER émis correspond à la clé et aux deux URL CRL. Le script refuse d'écraser ses sorties ; un échec entre les deux écritures peut laisser le premier fichier chiffré à examiner manuellement.

```powershell
python .\tools\prepare_server_csr.py --scope LAB_ONLY --server-name kvp-p10-server.lab.invalid --listen-a 198.18.10.1:4433 --listen-b 198.18.20.1:4433 --encrypted-key-output '<repertoire-prive>\server-encrypted.pem' --csr-output '<repertoire-prive>\server.csr.pem'
```

```powershell
python .\tools\run_encrypted_server.py --scope LAB_ONLY --server-exe .\moteur\kvp-server-lab.exe --listen-a 198.18.10.1:4433 --listen-b 198.18.20.1:4433 --server-cert '<serveur.der>' --server-cert-sha256 '<SHA256_SERVEUR_APPROUVE>' --encrypted-key '<serveur-encrypted.pem>' --encrypted-key-sha256 '<SHA256_PEM_APPROUVE>' --client-ca '<ca.der>' --client-ca-sha256 '<SHA256_CA_APPROUVE>' --policy '<policy.json>' --signature '<policy.sig>' --signer-public '<policy-public.bin>'
```

Le script ne crée pas de CA ou de certificat. Le mode `--loopback-test` et l'entrée de mot de passe redirigée servent uniquement aux bancs locaux. Le démarrage à deux écoutes avec clé fournie par stdin a été testé localement avec une PKI éphémère ; ni le lanceur complet ni le service sur VM ne sont qualifiés par cet essai.

Les nouveaux paquets enregistrent le service client avec `--service-lab-pilot` ; son démarrage exige un manifeste machine v2 et ne retombe pas sur les anciennes variables SCM. Le marqueur d'installation conserve ce mode pour le retrait et sa restauration. Les installations historiques en schéma 1 avec `--service-lab` restent reconnues pour leur désinstallation. L'installateur RC1 exige avant copie un unique miniport PnP `ROOT\KERMARIAVPNLAB` présent, état `OK`, version `0.0.1.4`. Il refuse une autre version ou plusieurs miniports ambigus ; cette vérification ne prouve pas seule l'empreinte du SYS chargé ni sa compatibilité complète avec le chemin de données. L'opérateur doit comparer ces éléments à l'inventaire et au point de retour natifs de chaque VM. Aucun pilote n'est installé ou remplacé par RC1.

Ces commandes sont destinées à être exécutées **localement dans la VM de laboratoire cible**, dans une console PowerShell administrateur. Le développement et les tests de ce dossier n'exécutent aucune installation. L'opérateur doit fournir le **nom Windows exact de la VM** (commençant par `KVP-`), son **UUID SMBIOS invité** (qui peut différer de l'UUID Hyper-V) et l'empreinte SHA-256 du `manifest.json` obtenue par un canal de confiance distinct. L'empreinte tirée du paquet seul ne prouve pas son origine. Le script vérifie l'hyperviseur et refuse les noms d'hôtes de production connus.

Pour le serveur, choisir explicitement deux ports distincts supérieurs à 1023 pour l'API et le moteur. Ils sont contrôlés contre les sockets TCP et UDP existants mais **ne sont pas réservés** ; un autre processus peut les occuper ensuite. Aucun service serveur n'est créé : le moteur exige des paramètres PKI absents du paquet, et l'API et le Web demandent encore une configuration d'exploitation séparée.

```powershell
.\install\Install-Components.ps1 -Scope LAB_ONLY -Role serveur -PackageDirectory 'C:\LAB_ONLY\builds\core-v01-run01\Kermaria-Core-Server-v0.1.0-rc.1' -ExpectedManifestSha256 '<SHA-256 indépendant>' -ExpectedComputerName 'KVP-EXEMPLE-01' -ExpectedGuestSmbiosUuid '<UUID SMBIOS invité>' -ApiPort 5088 -EnginePort 5089 -WhatIf
.\install\Install-Components.ps1 -Scope LAB_ONLY -Role client -PackageDirectory 'C:\LAB_ONLY\builds\core-v01-run01\Kermaria-Core-Client-Windows-v0.1.0-rc.1' -ExpectedManifestSha256 '<SHA-256 indépendant>' -ExpectedComputerName 'KVP-EXEMPLE-01' -ExpectedGuestSmbiosUuid '<UUID SMBIOS invité>' -WhatIf
```

Après validation du plan et des prérequis, retirer `-WhatIf` sur la VM autorisée. La cible est fixe sous `%ProgramFiles%\Kermaria VPN LAB_ONLY\serveur` ou `client`. Le script vérifie dans l'invité `Win32_ComputerSystem.Manufacturer = Microsoft Corporation`, `Model = Virtual Machine`, le nom et l'UUID SMBIOS attendu ; il ne dépend pas de `HypervisorPresent`. **Ces champs ne prouvent pas à eux seuls le vSwitch Private ni l'UUID Hyper-V** : l'opérateur doit contrôler l'isolation de la VM côté hôte avant l'exécution. Le script refuse une cible préexistante, une racine inconnue, une jonction, un propriétaire/ACL inattendu, un paquet altéré, un service client déjà présent ou les runtimes .NET 10 nécessaires absents. Il copie les seuls fichiers inscrits au manifeste, consigne une marque de propriété sans secret et crée le service client `KermariaVpnLabAgent` sous LocalSystem avec SID de service `unrestricted`, en démarrage manuel et **sans le lancer**. Le serveur exige .NET et ASP.NET Core 10 ; le client exige .NET et .NET Desktop 10. L'absence de pilote, de profil et de politique signée interdit de conclure à un VPN opérationnel.

L'installation tente de supprimer ses fichiers et son service si une étape échoue. Le rollback et le retrait suppriment individuellement les seuls fichiers du manifeste et de l'état d'installation dont les empreintes correspondent ; un fichier ou dossier étranger provoque un refus et est conservé. Le désinstallateur compare `install-state.json` au manifeste vérifié avant toute suppression. En cas d'échec du retrait, la désinstallation conserve une sauvegarde `.rollback-*` et tente de restaurer les fichiers et le service. Le SCM peut conserver un service « marqué pour suppression » ; cette restauration ne peut pas être garantie sans redémarrage ou intervention locale. Ne pas effacer manuellement le dossier de sauvegarde avant d'avoir constaté l'état réel du service et des fichiers. Le désinstallateur refuse un service client en marche : l'arrêter proprement avant l'opération.

```powershell
.\install\Uninstall-Components.ps1 -Scope LAB_ONLY -Role client -ExpectedManifestSha256 '<SHA-256 indépendant>' -ExpectedComputerName 'KVP-EXEMPLE-01' -ExpectedGuestSmbiosUuid '<UUID SMBIOS invité>' -WhatIf
.\install\Uninstall-Components.ps1 -Scope LAB_ONLY -Role serveur -ExpectedManifestSha256 '<SHA-256 indépendant>' -ExpectedComputerName 'KVP-EXEMPLE-01' -ExpectedGuestSmbiosUuid '<UUID SMBIOS invité>' -WhatIf
```

Pour les vérifications locales sans installation : `powershell -NoProfile -File .\distribution\core-v0.1\Test-Local.ps1`. Elles couvrent les décisions d'admission et les refus ciblés, sans prouver le comportement SCM sur une VM. `-WhatIf` effectue les contrôles en lecture seule de la VM cible avant toute action et peut donc refuser sur un poste de développement.

## Santé et recette DEV

Sur chaque VM client autorisée, relever avant et après opération le nom et l'UUID invité, le matériel PnP `ROOT\KERMARIAVPNLAB`, sa version `0.0.1.4`, son état PnP, le service noyau `KermariaVpnLab`, le service `KermariaVpnLabAgent`, le miniport et ses adresses/routes/DNS. `-WhatIf` sur l'installateur RC1 vérifie l'identité invitée, les empreintes et la version du miniport sans copier de fichier. Après installation et enrôlement légitime, le CLI `cli\Kermaria.PilotCli.Lab.exe list` puis `status` interroge l'IPC : le code de sortie et la réponse sont à conserver. `accepted` ne prouve jamais `Connected` ; corréler le statut du service et du miniport avec les sessions authentifiées du relais. Le serveur doit afficher ses deux écouteurs `LAB_ONLY READY` et `LAB_ONLY LISTEN`, et le service CRL doit répondre avec la CRL actuelle. Ces contrôles ne démarrent pas automatiquement une session.

Avant tout retrait, demander `disconnect` avec l'identifiant de session renvoyé par l'IPC, constater `Disconnected`, la fermeture de session côté relais et l'acquittement de révocation, puis comparer l'inventaire réseau initial. Un échec de fermeture, de propriété ou de correspondance des empreintes interdit le nettoyage automatique et doit être traité dans le seul laboratoire avec le checkpoint vérifié. Conserver les anciennes installations et leur retour arrière tant que la compatibilité RC1 n'est pas démontrée.

Pour une livraison installable et un GO LAB du tunnel, il faut notamment un pilote de la source exacte, construit et signé selon la politique du laboratoire, une admission et un chemin NDIS qualifiés, une installation complète avec retour arrière éprouvé sur la VM cible et la preuve du cycle réel sur deux VM. Les prérequis de production incluent notamment les qualifications Windows Server, signature, Secure Boot/HVCI, sécurité et exploitation ; ils ne sont pas établis ici.
