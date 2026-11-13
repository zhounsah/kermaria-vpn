# Fixtures PKI publiques — Core V0.1 LAB_ONLY

Pour la préparation explicite de deux bindings et les limites de reprise de la campagne 10D, voir [reprise du 6 novembre](REPRISE_10D_20261106.md). Les passages ci-dessous décrivent aussi l'ancienne commande à un seul binding ; l'option à deux clients ne réalise pas l'émission des certificats serveur.

Cet outil construit en mémoire une autorité EC P-256, un certificat serveur et deux certificats clients valides une heure, ainsi qu'une politique v2 Ed25519 signée avec deux ports et deux ACL directionnelles. Il écrit un seul manifeste JSON contenant uniquement les certificats DER, les octets exacts de politique, la signature et la clé publique de signature, encodés en base64 avec leurs empreintes SHA-256. Les clés privées ne sont pas sérialisées ; elles disparaissent à la fin du processus. Chaque exécution crée de nouvelles clés, numéros de série et dates : la procédure est reproductible, les octets ne sont pas déterministes.

### Manifeste machine v2 après émission légitime

`build_machine_manifest.py` assemble un manifeste public utilisable par `Kermaria.Agent.exe --import-pilot-manifest`. Il ne crée aucune CA, clé ou identité. Son entrée JSON contient exactement `Version: 2`, `Revision` positive, `Organization` et `Profiles` (1 à 8). Chaque profil contient `Id`, `DisplayName`, `AuthorizedSids` (SID individuels), `Settings`, `ClientCertificateDerPath` et `ClientCertificateSha256`. `Settings` contient les onze champs du profil machine sauf `ROOT_SHA256` et `CLIENT_SHA256`, calculés depuis les DER. Le certificat CA public et son empreinte approuvée sont des arguments distincts. Exemple de structure, à remplacer par des valeurs LAB observées :

```json
{"Version":2,"Revision":1,"Organization":"org-lab","Profiles":[{"Id":"client-1","DisplayName":"Client 1","AuthorizedSids":["S-1-5-21-1-2-3-1001"],"Settings":{"LOCAL_IP":"198.18.10.2","REMOTE_IP":"198.18.10.1","REMOTE_PORT":"4433","LUID":"1","INSTANCE_ID":"11111111111111111111111111111111","MAC":"020000000001","ORGANIZATION":"org-lab","HUB":"hub-lab","PORT":"1","VLAN":"10","SERVER_NAME":"kvp-p10-server.lab.invalid"},"ClientCertificateDerPath":"C:\\LAB_ONLY\\client-1.der","ClientCertificateSha256":"<SHA256_DER_CLIENT>"}]}
```

```powershell
python lab/core-v0.1/pki/build_machine_manifest.py --source '<demande-publique.json>' --ca-der '<ca-publique.der>' --ca-sha256 '<SHA256_CA_APPROUVE>' --output '<manifeste-v2-neuf.json>'
Kermaria.Agent.exe --import-pilot-manifest '<manifeste-v2-neuf.json>' --organization org-lab
Kermaria.Agent.exe --validate-pilot-profiles "$env:ProgramData\KermariaVpnLab\profiles.json"
```

L'import élevé contrôle le contenu puis publie dans le répertoire machine à ACL fiables ; la validation relit ce fichier publié. Vérifier séparément les SID, adresses, LUID, instance PnP, MAC, port, VLAN, révision et provenance des empreintes avant l'import. Le script refuse une sortie préexistante et vérifie la signature du certificat client par la CA EC, son identité et son EKU TLS client. Il ne vérifie pas l'enrôlement natif, la CRL en ligne, l'admission QUIC ni le miniport. Pour deux VM, créer un manifeste distinct par VM avec la même organisation et les profils effectivement présents sur chacune. `Prepare-PilotProfile-LAB.ps1` ne prépare que l'ancien format v1 et ne sert pas à ce parcours Core V0.1.

Prérequis : Python 3 avec `cryptography` (testé localement avec 50.0.2). Depuis la racine du worktree, choisir un chemin de sortie inexistant dont le parent existe :

```powershell
python lab/core-v0.1/pki/core_pki.py generate --scope LAB_ONLY --organization org-lab --hub hub-lab --output "$env:TEMP\kvp-core-fixture.json"
python lab/core-v0.1/pki/core_pki.py verify "$env:TEMP\kvp-core-fixture.json"
python -m unittest discover -s lab/core-v0.1/pki -p "test_*.py" -v
```

Les identifiants acceptent 1 à 64 caractères ASCII alphanumériques, `_` ou `-`. La création refuse un fichier existant. La vérification refuse les clés JSON dupliquées, les objets inattendus, une empreinte ou une signature incorrecte, une chaîne ou un usage invalide, une expiration, et une politique différente du profil de fixture. Elle vérifie aussi les associations exactes entre certificats et ports, organisation, hub, VLAN, MAC et ACL. Aucun réseau, magasin de certificats, VM ou service n'est touché.

Les empreintes et la signature attestent de la cohérence interne ; **le manifeste n'authentifie pas son émetteur** : un tiers peut remplacer l'ensemble et signer avec sa propre clé. Pour établir une origine, obtenir une empreinte de clé de confiance par un canal indépendant et appliquer une procédure d'autorisation distincte. La création d'une fixture ne prouve aucune autorisation d'enrôlement.

Cette fixture est volontairement inutilisable comme identité VPN : les clés privées TLS et celle de signature ne sont pas disponibles après génération. Le runtime peut placer de la mémoire dans un fichier d'échange ou un dump ; l'outil ne garantit pas son effacement sécurisé. Aucun CSR, certificat d'identité persistant, renouvellement, CRL ni signature de politique opérationnelle ne sont fournis. Le serveur consomme une politique JSON v2 exacte, une signature Ed25519 brute et une clé publique brute, ainsi que des certificats DER et une clé serveur PKCS#8 DER ; voir `crates/kvp-server/README.md`. La compatibilité de ces fixtures avec le validateur Rust n'a pas été exécutée. Le générateur historique `lab/linux/generer-identites-lab.py` écrit des clés de laboratoire sur disque ; ses garanties de stockage dépendent de la plateforme. Une voie autorisée de CSR et de provisionnement avec clés protégées reste à intégrer et qualifier, ainsi que le journal anti-rejeu Windows et la révocation de sessions. Aucun GO LAB pour le VPN ne découle de cet outil.

## Émission à partir d'un CSR machine

### Profil updater P-256 : proposition pour revue uniquement

Le contrôle a rejeté avant création du processus, le 4 novembre 2026 à 20:18:18.729 UTC, la commande composite `call_826dc79af7e548669fde43a252ac1523` : initialisation CA, création de deux CSR RSA, émission et nettoyage. Le motif précis n'est pas indiqué. Le profil ci-dessous est une préparation de code distincte ; il ne lève pas ce refus et ne constitue pas une autorisation. **Aucune campagne réelle : attendre une autorisation explicite du contrôle pour la procédure et les cibles exactes, ainsi qu'un opérateur habilité.**

`Initialize-LabAuthority.ps1 -Purpose UpdateMtls` prévoit CA P-256 et CRL initiale seulement, sans clé ni signataire Ed25519. L'ancien usage par défaut reste `Default`. La clé CA est chiffrée en PKCS#8 ; son secret d'enveloppe est protégé par DPAPI utilisateur. Les secrets passent en mémoire et sur stdin redirigé, jamais comme argument. L'initialisation refuse les destinations existantes et ne réalise aucun nettoyage. Toute erreur partielle nécessite un examen manuel. La CRL est valide au plus 12 heures ; son renouvellement et sa publication authentifiée sont à organiser, sans réinitialisation abusive.

`validate-updater` valide un CSR public sans CA, mot de passe, écriture ni émission ; `issue-updater` réutilise ce même validateur. Le CSR doit être un DER exact ou un seul PEM `CERTIFICATE REQUEST` ou `NEW CERTIFICATE REQUEST`, P-256 signé ECDSA/SHA-256. Le pin porte sur les octets d'entrée exacts, avant décodage. L'émission exige en outre une CA épinglée et une CRL signée valide. Client : sujet exact `CN=Kermaria Update LAB_ONLY`, EKU ClientAuth seul, SAN URI unique `urn:kermaria:update:LAB_ONLY:org-lab:<uuid-canonique-minuscule>`. Serveur : sujet composé seulement du CN explicitement approuvé (espaces acceptés), EKU ServerAuth seul et SAN IP unique `198.18.30.1`. Pour le serveur, le CSR peut aussi demander ensemble un Key Usage critique limité à la signature et un SKI non critique calculé sur sa clé publique. Toute autre extension est refusée. Les attributs PKCS#10, dont ceux de Microsoft, ne sont pas copiés ; le certificat est construit avec une liste fermée d'extensions. La clé privée machine reste sur son détenteur ; l'émetteur reçoit seulement le CSR. Les certificats sont limités à 24 heures et à la validité de la CA.

Les deux CSR publiques existantes ont été validées en lecture seule par l'API et la CLI, avec leurs pins bruts inchangés, sans signature : `clone-a7dc1752.csr.der` et `server-198.18.30.1.req`. Le second utilise le PEM Windows `NEW CERTIFICATE REQUEST` et le CN `Kermaria Update DEV LAB_ONLY`. Ces résultats ne constituent pas une approbation d'identité ou d'émission.

Exemple de validation **sans signature** de la demande serveur publique observée :

```powershell
python lab/core-v0.1/pki/enrollment.py --scope LAB_ONLY validate-updater --csr 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-updater-csr-20261107\server-198.18.30.1.req' --csr-sha256 9bfe758a425a793a96feb4294217d1039dce231244b061c2da34827855e80191 --role server --server-cn 'Kermaria Update DEV LAB_ONLY'
```

Les commandes suivantes sont **des propositions non exécutées**, à relire et compléter, sans les interpréter comme une autorisation. Les valeurs entre chevrons sont des valeurs publiques à remplacer après vérification indépendante ; les fichiers de sortie doivent être inexistants. Le dossier public doit exister et être protégé. La distribution HTTP de la CRL reste à concevoir et autoriser.

```powershell
.\lab\core-v0.1\pki\Initialize-LabAuthority.ps1 -Scope LAB_ONLY -RunId '<RUN_ID_UNIQUE>' -Purpose UpdateMtls

$run = '<RUN_ID_UNIQUE>'
$pin = '<SHA256_DER_CA_APPROUVE_INDEPENDAMMENT>'
$issuer = Join-Path $env:LOCALAPPDATA "KermariaVPN\Phase10PolicySigning\$run"
$out = '<DOSSIER_PUBLIC_EXISTANT>'
$crlUrl = 'http://198.18.30.1/ca.crl'

.\lab\core-v0.1\pki\Invoke-LabEnrollment.ps1 -Scope LAB_ONLY -RunId $run -Operation issue-updater -ExpectedPublicPin $pin -EnrollmentArguments @('--csr',"$out\client.csr.der",'--csr-sha256','<SHA256_CSR_CLIENT_APPROUVE>','--role','client','--organization','org-lab','--client-id','<UUID_CANONIQUE_APPROUVE>','--crl',"$issuer\crl.der",'--crl-url',$crlUrl,'--hours','8','--output',"$out\client.der")

.\lab\core-v0.1\pki\Invoke-LabEnrollment.ps1 -Scope LAB_ONLY -RunId $run -Operation issue-updater -ExpectedPublicPin $pin -EnrollmentArguments @('--csr',"$out\server-198.18.30.1.req",'--csr-sha256','<SHA256_CSR_SERVEUR_APPROUVE>','--role','server','--server-cn','Kermaria Update DEV LAB_ONLY','--crl',"$issuer\crl.der",'--crl-url',$crlUrl,'--hours','8','--output',"$out\server.der")
```

Ces commandes n'installent aucune confiance ni certificat, ne modifient aucune VM et ne démarrent aucun serveur CRL. Les tests utilisent uniquement des clés et CSR de test éphémères ; ils ne signent aucun CSR réel et ne prouvent ni chaîne Windows, révocation en ligne ni mTLS.

### Initialiser une autorité LAB persistante

`Initialize-LabAuthority.ps1` crée une CA EC P-256 et une clé de politique Ed25519 indépendantes, valides 48 heures, dans un nouveau sous-dossier de `%LOCALAPPDATA%\KermariaVPN\Phase10PolicySigning`. Le wrapper refuse un identifiant déjà présent, retire l'héritage ACL, accorde seulement le contrôle total à l'utilisateur courant et à SYSTEM, puis protège une enveloppe aléatoire par DPAPI utilisateur. `init_authority.py` écrit deux clés PKCS#8 chiffrées, la CA publique DER, les 32 octets publics Ed25519 et les empreintes publiques. Une erreur laisse le dossier partiel intact pour inspection ; aucune clé ni état antérieur n'est supprimé. L'enveloppe DPAPI ne doit pas être copiée vers Git ou un autre hôte : l'émetteur devra être invoqué sous le même utilisateur Windows.

```powershell
.\lab\core-v0.1\pki\Initialize-LabAuthority.ps1 -Scope LAB_ONLY -RunId 'core-v01-<identifiant-unique>'
```

Cette initialisation ne crée aucun certificat feuille, CRL ou politique signée, et n'installe rien en VM. Contrôler séparément les empreintes de la CA et du signataire avant de les autoriser comme pins. Le script d'initialisation est distinct de l'ancien wrapper d'essai CSR avec nettoyage, refusé par le contrôle d'exécution ; si cette opération est refusée à son tour, ne pas la rejouer par un autre canal.

### Utiliser une autorité persistante déjà autorisée

`Invoke-LabEnrollment.ps1` relie l'enveloppe DPAPI de l'initialiseur à l'interface `--password-stdin` de `enrollment.py` pour `crl`, `issue`, `issue-server` et `sign-policy`. Il vérifie le dossier sous `%LOCALAPPDATA%`, son ACL explicite, les fichiers non redirigés, les empreintes publiques et un pin transmis séparément par l'opérateur. Les chemins des clés et les pins ne peuvent pas être remplacés dans `-EnrollmentArguments`. Le mot de passe ne figure ni dans les arguments du processus, ni dans la sortie. Le wrapper doit être utilisé sous la même identité Windows que l'initialiseur ; son exécution reste soumise au contrôle de la plateforme. Il **ne crée aucune CA** et ne donne aucune autorisation d'émission à lui seul.

Exemple de syntaxe, **après création et autorisation indépendantes de la CA**, avec une destination publique nouvelle et le vrai pin approuvé par un canal distinct :

```powershell
.\lab\core-v0.1\pki\Invoke-LabEnrollment.ps1 -Scope LAB_ONLY -RunId '<campagne-LAB-unique>' -Operation crl -ExpectedPublicPin '<SHA256_CA_DER_APPROUVE>' -EnrollmentArguments @('--initial','--output','<dossier-public-neuf>\crl-1.der')
```

Pour les certificats client et serveur, fournir à `-EnrollmentArguments` les mêmes `--csr`, `--csr-sha256`, identités, URL CRL et `--output` que dans les commandes `issue` et `issue-server` ci-dessous, en omettant `--ca-cert`, `--ca-key` et `--ca-sha256` ajoutés et contrôlés par le wrapper. Pour `sign-policy`, fournir `--document`, son hash approuvé, `--initial` ou `--previous-dir`, et les deux sorties ; le pin attendu est celui de la clé publique Ed25519. L'analyse syntaxique PowerShell du wrapper et le test Python du mot de passe transmis par stdin passent localement ; le wrapper n'a pas été exécuté avec une autorité persistante ou sur une VM. Aucune qualification native n'en découle.

`enrollment.py` est une seconde voie, distincte de la fixture ci-dessus. Elle consomme le CSR public produit par `MachineEnrollmentLab.RequestCsr`, émet un certificat client DER et prépare une politique signée. L'émetteur et la clé machine du client sont distincts : la clé client reste sur le poste qui a créé le CSR. `MachineEnrollmentLab` est intégré au dépôt pilote ; son exécution sur les deux VM et l'association native des CSR aux miniports restent à valider.

L'outil exige une CA racine EC P-256 existante avec usages de signature des certificats et des CRL, son certificat public DER et sa clé PKCS#8 **chiffrée** locale ; il exige séparément une clé Ed25519 PKCS#8 chiffrée existante. Il refuse une clé sous un dépôt Git, une clé non chiffrée ou absente et une empreinte de CA ou de signataire différente de celle fournie. Les mots de passe sont saisis à l'invite, sans argument ni variable d'environnement. Les clés sont déchiffrées en mémoire pendant l'opération : cette variante ne prend pas en charge une clé CA Windows non exportable ou un HSM. L'opérateur doit protéger les fichiers, leurs ACL, la sauvegarde, le poste émetteur et le fichier d'échange ; ces protections ne sont pas vérifiées par le script. Ne pas utiliser de clé de production.

L'opérateur autorisé vérifie indépendamment l'identité du demandeur, l'organisation, le profil, l'empreinte **des octets PEM exacts du CSR**, l'empreinte DER de la CA et l'empreinte SHA-256 des **32 octets bruts** de la clé publique Ed25519. Les empreintes indiquées sur la ligne de commande constituent ses entrées d'approbation ; l'outil ne fournit pas de registre d'autorisation, de séparation des rôles, ni de signature de cette approbation. Une demande présentée par le client ne s'autorise pas elle-même. Le CSR doit contenir exactement le sujet `CN=profil, O=organisation`, une clé RSA 3072, une signature RSA/SHA-256 et le seul EKU client TLS. Le sujet est repris depuis le CSR pour préserver son encodage DER. Le certificat contient une extension CRL Distribution Points explicite et expire au maximum après 24 heures et avant l'expiration de la CA. L'option `--crl-url` peut être répétée deux fois pour les deux segments privés ; les URL doivent être distinctes et rester dans `198.18.0.0/15` ou `localhost`.

`issue-server` émet, avec la même CA préexistante et une CRL valide, un certificat serveur DER public depuis un CSR RSA 3072 signé. Le CSR doit porter exactement `CN=<nom>.lab.invalid`, l'EKU `serverAuth` et un SAN contenant ce nom et les une ou deux IP privées autorisées. La clé privée est créée et protégée séparément sur le relais ; l'émetteur ne la reçoit pas. Pour la topologie 10D à deux listeners, un seul certificat peut contenir les deux adresses SAN et les deux URL CRL LAB_ONLY distinctes. Une seule URL reste acceptée. Exemple après approbation du CSR et des empreintes :

```powershell
python lab/core-v0.1/pki/enrollment.py --scope LAB_ONLY issue-server --ca-cert '<CA.der>' --ca-key '<CA-key-encrypted.pem>' --ca-sha256 '<CA_SHA256>' --csr '<server.csr>' --csr-sha256 '<CSR_SHA256>' --server-name kvp-p10-server.lab.invalid --server-ip 198.18.10.1 --server-ip 198.18.20.1 --crl '<CA.crl>' --crl-url 'http://198.18.10.1:18080/lab.crl' --crl-url 'http://198.18.20.1:18080/lab.crl' --output '<server.der>'
```

Ces commandes ne créent pas de CA et ne configurent ni confiance Windows, ni relais, ni listener. Vérifier indépendamment les CSR, leur détenteur et les URL avant émission ; ne jamais placer les clés privées dans Git ou dans les preuves.

La CRL et la politique révoquée sont deux contrôles distincts. Le client utilise `X509RevocationMode.Online` : un serveur HTTP de CRL déjà autorisé doit être accessible depuis chaque client sur le réseau isolé. L'outil accepte uniquement `localhost` ou une adresse IPv4 `198.18.0.0/15`, sans identifiants ni paramètres d'URL. Il ne démarre aucun serveur HTTP et ne prouve pas son accessibilité. L'exemple ci-dessous suppose un unique segment où `http://198.18.10.1/ca.crl` est accessible ; une topologie à plusieurs segments doit prévoir une distribution CRL adaptée avant l'essai. L'URL HTTP et la CRL sont publiques, la CRL est signée par la CA. Utiliser une horloge correcte et remplacer la CRL avant son échéance, au plus tard 12 heures après sa création.

### Séquence à exécuter ultérieurement par les opérateurs autorisés

Ces commandes décrivent le protocole ; elles n'ont pas été exécutées sur VM. Les fichiers sous `$issuer` sont déjà provisionnés localement et protégés. Les répertoires `$out`, `$out\v1` et `$out\v2` existent et les fichiers de sortie n'existent pas. Reporter les valeurs approuvées ; ne pas utiliser les exemples d'empreintes comme valeurs réelles.

```powershell
$pki = 'lab/core-v0.1/pki/enrollment.py'
$issuer = 'C:\LAB_ONLY\issuer'
$out = 'C:\LAB_ONLY\public'
$caPin = '<SHA256_CERTIFICAT_CA_DER_APPROUVE>'
$signerPin = '<SHA256_CLE_ED25519_BRUTE_APPROUVEE>'
$csrPin = '<SHA256_CSR_PEM_APPROUVE>'

# Initialisation unique de la CRL ; ensuite toujours fournir la dernière CRL publiée.
python $pki --scope LAB_ONLY crl --ca-cert "$issuer\ca.der" --ca-key "$issuer\ca-key-encrypted.pem" --ca-sha256 $caPin --initial --output "$out\crl-1.der"

# Publier les octets de crl-1.der sous l'URL CRL autorisée avant l'installation client.
# csr.pem provient de --enrollment-csr sur le poste cible après validation du demandeur.
python $pki --scope LAB_ONLY issue --ca-cert "$issuer\ca.der" --ca-key "$issuer\ca-key-encrypted.pem" --ca-sha256 $caPin --csr "$out\csr.pem" --csr-sha256 $csrPin --organization org-lab --profile client-1 --crl "$out\crl-1.der" --crl-url http://198.18.10.1/ca.crl --hours 8 --output "$out\client.der"

# Le certificat public DER peut ensuite être transféré vers le client par le canal autorisé.
# L'agent de la branche d'enrôlement offre :
# Kermaria.Agent.exe --enrollment-install client-1 C:\LAB_ONLY\client.der --organization org-lab

python $pki --scope LAB_ONLY prepare-policy --certificate "$out\client.der" --organization org-lab --hub hub-lab --port 1 --vlan 10 --mac 020000000001 --hours 8 --output "$out\v1\policy.json"
$policyPin = (Get-FileHash -Algorithm SHA256 "$out\v1\policy.json").Hash
python $pki --scope LAB_ONLY sign-policy --document "$out\v1\policy.json" --document-sha256 $policyPin --key "$issuer\policy-key-encrypted.pem" --signer-sha256 $signerPin --initial --output-signature "$out\v1\policy.sig" --output-public "$out\v1\policy-public.bin"
python $pki --scope LAB_ONLY verify-policy --document "$out\v1\policy.json" --signature "$out\v1\policy.sig" --public "$out\v1\policy-public.bin" --signer-sha256 $signerPin
```

L'approbateur doit examiner la politique et son empreinte avant de lancer la signature ; le calcul d'empreinte seul ne vaut pas approbation. La politique initiale crée un seul binding, aucune règle de transfert et donc aucune communication entre ports. MAC, VLAN, port et hub doivent correspondre aux valeurs explicitement autorisées et aux observations réelles du client. Pour plusieurs clients, préparer une politique v2 JSON complète, faire examiner ses bindings et ACL, puis la signer avec `--previous-dir` et une révision strictement supérieure. L'outil valide un sous-ensemble sans routeur ; il ne remplace pas le validateur Rust ni les contrôles d'autorisation du serveur.

Avant publication, transférer **par un canal distinct authentifié** le pin `$signerPin` au serveur, vérifier le SHA-256 de `policy-public.bin`, puis configurer ce fichier brut comme clé de confiance du serveur. La clé présente dans le paquet ne s'authentifie pas elle-même. Transférer aussi le certificat CA public et la politique `policy.json` avec sa signature brute `policy.sig` ; le serveur attend ces octets exacts. Utiliser un répertoire de staging distinct et la procédure de publication du serveur, protéger les fichiers et son journal anti-rejeu, puis confirmer que la révision a effectivement été acceptée. La publication n'est pas effectuée par l'outil ; une signature valide ne prouve ni son application ni une admission QUIC.

### Révocation et expiration

Pour révoquer le client, créer d'abord les deux objets publics ci-dessous. La CRL conserve les numéros révoqués de la CRL précédente. La politique conserve les empreintes déjà révoquées et incrémente la révision :

```powershell
python $pki --scope LAB_ONLY crl --ca-cert "$issuer\ca.der" --ca-key "$issuer\ca-key-encrypted.pem" --ca-sha256 $caPin --previous-crl "$out\crl-1.der" --revoke-cert "$out\client.der" --output "$out\crl-2.der"
python $pki --scope LAB_ONLY prepare-revocation --previous-dir "$out\v1" --signer-sha256 $signerPin --certificate "$out\client.der" --output "$out\v2\policy.json"
$policyPin2 = (Get-FileHash -Algorithm SHA256 "$out\v2\policy.json").Hash
python $pki --scope LAB_ONLY sign-policy --document "$out\v2\policy.json" --document-sha256 $policyPin2 --key "$issuer\policy-key-encrypted.pem" --signer-sha256 $signerPin --previous-dir "$out\v1" --output-signature "$out\v2\policy.sig" --output-public "$out\v2\policy-public.bin"
python $pki --scope LAB_ONLY verify-policy --document "$out\v2\policy.json" --signature "$out\v2\policy.sig" --public "$out\v2\policy-public.bin" --signer-sha256 $signerPin
```

Publier la nouvelle CRL à la même URL et la nouvelle politique côté serveur, vérifier leur prise en compte, puis tester le refus de reconnexion et la fermeture des sessions déjà établies. Les caches CRL Windows, les délais et l'application effective ne sont pas qualifiés ici. Pour renouveler une CRL sans nouvelle révocation, reprendre la dernière CRL avec `--previous-crl` sans `--revoke-cert`. Conserver hors de portée des modifications non autorisées les empreintes de la dernière CRL et de la dernière politique effectivement publiées : le script vérifie leur signature et leur contenu, mais ne détecte pas le remplacement par un ancien fichier encore valide ni l'utilisation abusive de `--initial`. Préserver aussi le journal anti-rejeu du serveur ; aucune garantie de stockage durable n'est acquise ici. À expiration du certificat ou de la politique, une nouvelle émission ou révision autorisée est nécessaire ; ne pas contourner les contrôles de chaîne ou de révocation.

### Preuves et limites

Les tests locaux créent des secrets temporaires, un CSR et une CA de test : ils vérifient émission, signatures, pins, refus, renouvellement CRL, révocation de politique et absence d'écrasement. Un test .NET 10 reproduit la construction `CertificateRequest` de `CreateCsr` et vérifie l'égalité binaire du sujet émis. Ce n'est pas un appel réel à `RequestCsr` : celui-ci exige notamment le miniport et la clé machine Windows. Le test facultatif `KVPN_TEST_RUST=1` soumet deux révisions au vrai `kvp-policy` ; il a réussi sur le pilote avec la chaîne LLVM/MinGW documentée dans `docs/BUILD_WINDOWS.md` (`CC=clang`, linker Cargo `clang`, `RUSTFLAGS=-C link-self-contained=yes`). La suite pilote compte 19 tests réussis avec cette option le 6 novembre, dont deux tests de l'initialiseur sur fichiers temporaires. L'import de certificat, la vérification CRL Windows en ligne, l'application de la politique par le moteur Rust, l'admission mTLS et la fermeture d'une session révoquée restent **non testés nativement**. Aucun test réseau réel ni opération de VM n'a été exécuté. Aucun GO LAB ou production n'en découle.
