# V2-13 — PKI et bootstrap : candidat en développement

**Statut : code compilé et tests locaux sur fixtures ; campagne PREPRODUCTION_CANDIDATE non qualifiée.** Une nouvelle CA et une CRL initiale ont été créées sur la VM serveur V213 autorisée ; aucun certificat client n'a été émis par cet agent. Au dernier contrôle effectué par cet agent, le service HTTP n'était pas installé. Les éléments natifs sont consignés sous `mission-v2-13/evidence/pki-native`. L'ancien appel refusé `MachineCaInit + MachineCsrIssue + cleanup` est exclu ; [trace du refus HTTP distinct](../ops/review/v213-crl-http-refusal/README.md).

## Contexte de campagne communiqué

Le profil unique est `PREPRODUCTION_CANDIDATE`, avec une autorité autonome distincte d'AD CS de production et de `LAB_ONLY`. Machines nouvelles depuis WIM, pas des clones : serveur `KVP-V213-SERVER-CLEAN-20261108` / Windows `KVP-V213-SRV`, client `CLIENT-CLEAN` / `KVP-V213-C1`, pair `PEER-CLEAN` / `KVP-V213-C2`. Sous-réseau privé envisagé : `10.254.213.1`, `.2`, `.3` en `/29`, sans passerelle, sur le commutateur privé existant. Organisation `preprod-v213`, hub `candidate`. Ces valeurs sont des paramètres de campagne, **pas des valeurs par défaut actives ni des états observés**.

CRL envisagée : `http://10.254.213.1:18080/crl/v213-ca.crl`. SAN serveur envisagés : IP `10.254.213.1` et DNS `v213-server.candidate.invalid`. La même CA candidate est envisagée pour les identités client update et VPN ; leur contrôle d'usage et d'autorisation par chaque produit reste à intégrer et qualifier.

## Composants

`server/pki/Kermaria.Pki` fournit une CLI Windows .NET. `init` crée une CA ECDSA P-256 avec clé CNG machine non exportable dans `LocalMachine/My` et certificat public DER ; l'initialisation n'a pas été exécutée. Elle écrit un audit JSONL séparé avec UUID, début et résultat, sans clé privée. Si elle est interrompue, elle conserve les éléments partiels pour inventaire ; aucune suppression automatique ni reprise aveugle. `csr` crée une clé machine P-256 non exportable et une CSR PEM. Aucun export de clé client n'est prévu.

`configure` crée un registre JSON lié à l'empreinte SHA-256 de la CA, au fichier et à l'URL CRL. Il est protégé par un verrou de fichier exclusif ; les écritures remplacent atomiquement un fichier temporaire après flush. L'audit est une liste conservée **dans le snapshot JSON**, complétée par le code avec identifiant d'opération, action, cible, date et identité de processus. Ce n'est pas un journal append-only inviolable : ACL, intégrité, sauvegarde, horodatage et conservation indépendante doivent être qualifiés. Des réutilisations identiques sont reconnues lorsque le résultat enregistré est vérifiable ; les opérations incomplètes restent en échec pour enquête.

`issue` vérifie la signature CSR, le sujet approuvé, la clé P-256 et les SAN donnés par l'opérateur ; il construit EKU serveur/client, usages et point de distribution CRL. Il exige une CRL locale valide couvrant les révocations inscrites. Une réservation auditée précède la signature : après interruption, examiner le registre et les fichiers avant toute reprise. L'outil ne remplace pas un processus d'approbation ni un contrôle d'autorisation de l'opérateur.

`revoke` accepte un numéro déjà émis et un UUID d'opération. Il retire d'abord la CRL publique en la remplaçant par un fichier vide, puis enregistre révocation et audit ; le service doit alors répondre indisponible jusqu'à renouvellement. `renew` verrouille le registre, persiste la réservation du numéro avant signature, signe une CRL complète avec la CA épinglée, enregistre son empreinte puis remplace la publication dans le même répertoire. Un arrêt peut laisser un numéro inutilisé ; une panne entre étapes demande réconciliation. Les accès déjà en cours au fichier et les caches tiers ne sont pas maîtrisés par ce retrait ; le comportement concurrent reste à qualifier.

`server/pki/CrlService` est un éditeur HTTP compatible SCM qui valide empreinte émetteur, usage, émetteur, signature et validité avant de servir la CRL ; il répond 503 en cas d'erreur. Il conserve un checkpoint durable obligatoire et refuse une CRL antérieure ou différente de même numéro. La suppression ou restauration de ce checkpoint supprime cette protection ; son ACL et sa sauvegarde doivent être maîtrisées. Au premier démarrage, il ne détecte pas une ancienne CRL encore valide sans référence préalable. Le chemin, l'écoute et les fichiers sont configurables. Le moniteur peut, **uniquement si explicitement activé**, lancer `renew` via un exécutable et un registre locaux configurés ; par défaut il alerte seulement. Avec une CA réellement hors ligne, laisser cette option désactivée et définir une procédure de renouvellement autorisée. Avec une CA locale, les ACL de l'exécutable, du registre, du dossier public et de la clé, ainsi que l'identité SCM, doivent être qualifiées avant activation.

`bootstrap-accept` lie un certificat terminal à une clé CNG machine existante après vérification de correspondance de clé, chaîne directe vers la CA épinglée, EKU, téléchargement CRL HTTP sans cache ni redirection, signature et dates de CRL et absence du numéro dans la liste. Un checkpoint local conserve le numéro et l'empreinte de la dernière CRL et refuse les retours arrière ou deux CRL différentes de même numéro ; il doit être durable et protégé par ACL. Sur le tout premier téléchargement, l'outil ne peut pas détecter une CRL ancienne mais toujours valide sans référence externe. Cette vérification à l'installation ne remplace pas la vérification fraîche à chaque admission TLS/VPN ; aucun produit existant n'est raccordé.

Le contrôle frais commun est exposé par [Kermaria.Crl](../server/pki/Kermaria.Crl/README.md) : `FreshCrlVerifier.VerifyLeafAsync(leaf, issuerDer, pin, url, statePath, timeout, cancellationToken)`. Le certificat doit contenir exactement le CDP HTTP configuré. L'appel se termine normalement ou lève une exception ; un consommateur doit refuser l'admission sur tout échec, y compris concurrence et indisponibilité. `bootstrap-accept` utilise ce même composant.

Le wrapper Rust mentionné exige `server-key.der`. La commande distincte `server-csr` exige `--policy ALLOW_QUIC_SERVER_DER`, crée une **nouvelle clé serveur exportable** et sa CSR, et écrit un PKCS#8 DER privé dans un répertoire préexistant dont les ACL protégées et le propriétaire sont restreints à SYSTEM/Administrateurs. Le fichier reçoit lui-même ces ACL. L'audit contient seulement l'empreinte de clé publique. Cette exception n'exporte aucune clé préexistante, de CA ou de client. Une clé non exportable ne peut pas fournir ce DER : l'exception conserve donc une clé CNG serveur exportable, potentiellement réexportable par une identité autorisée ; elle ne doit pas être décrite comme non exportable. Les ACL et l'import par Rust ne sont pas qualifiés sur la cible.

## Contrat CLI préparatoire — ne pas exécuter avant coordination

Paramètres entre chevrons à fournir par l'opérateur. Ces commandes décrivent l'interface ; elles ne constituent pas une autorisation d'exécution ni une recette qualifiée.

```powershell
Kermaria.Pki.exe init --profile PREPRODUCTION_CANDIDATE --key-name <nom-ca-unique> --cn <cn-ca-approuve> --days <jours-ca> --out <ca-publique-der-absolu> --audit-out <audit-init-jsonl-absolu> --operation-id <uuid>
Kermaria.Pki.exe configure --profile PREPRODUCTION_CANDIDATE --state <registre-json-absolu> --issuer-sha256 <empreinte-ca-64-hex> --crl-path <crl-der-absolue> --crl-url <url-crl-http> --crl-hours <duree-heures> --operation-id <uuid>
Kermaria.Pki.exe renew --state <registre-json-absolu> --operation-id <uuid>
Kermaria.Pki.exe csr --key-name <nom-cle-machine-unique> --cn <cn-approuve> --san-uri <uri-client-candidate> --out <csr-pem-nouvelle>
Kermaria.Pki.exe server-csr --profile PREPRODUCTION_CANDIDATE --policy ALLOW_QUIC_SERVER_DER --key-name <nom-cle-serveur-unique> --cn <cn-serveur> --out <csr-serveur-pem-nouvelle> --secret-dir <repertoire-system-admins> --audit-out <audit-serveur-jsonl-absolu> --operation-id <uuid>
Kermaria.Pki.exe issue --state <registre-json-absolu> --operation-id <uuid> --csr <csr-pem-absolue> --out <cert-pem-absolu-nouveau> --kind client --subject-cn <cn-approuve> --san-uri <uri-client-candidate> --days <jours-certificat>
Kermaria.Pki.exe issue --state <registre-json-absolu> --operation-id <uuid> --csr <csr-pem-absolue> --out <cert-pem-absolu-nouveau> --kind server --subject-cn <cn-approuve> --sans <san-ip-ou-dns-separes-par-virgules> --days <jours-certificat>
Kermaria.Pki.exe revoke --state <registre-json-absolu> --serial <numero-hex> --reason <motif-X509RevocationReason> --operation-id <uuid>
Kermaria.Pki.exe bootstrap-accept --key-name <nom-cle-machine> --certificate <cert-pem-ou-der> --issuer <ca-der> --issuer-sha256 <empreinte-ca-64-hex> --crl-url <url-crl-http> --crl-state <checkpoint-absolu> --kind <client-ou-server-ou-server-quic-export>
```

Chaque UUID désigne une intention précise. Le registre, son verrou, le checkpoint et leurs répertoires exigent des ACL adaptées ; aucune ACL n'est posée automatiquement. Une erreur de reprise ou une opération incomplète ne doit pas être contournée par une nouvelle émission sans investigation. L'autorité n'installe pas automatiquement sa racine dans un magasin de confiance Windows ; le bootstrap utilise une ancre explicite épinglée.

Depuis v3, une CSR client doit porter exactement une URI dans sa seule extension SAN. La v4 accepte la forme générique `urn:kermaria:update:PREPRODUCTION_CANDIDATE:<organisation>:<clientId>` : chaque identifiant contient de 1 à 64 caractères ASCII minuscules, chiffres ou tirets, sans tiret initial ou final. L'émission vérifie la signature de la CSR, le CN approuvé et l'égalité exacte de cette URI à `--san-uri` avant de reconstruire un certificat à SAN URI unique, EKU client et CDP configuré. Les SAN DNS/IP clients, les SAN supplémentaires et les extensions CSR non approuvées sont refusés ; les SAN serveur DNS/IP restent inchangés. Pour la campagne en cours, l'organisation reste `preprod-v213` et les identités `v213-c1` et `v213-c2` ; leurs CSR v3 restent valables. Le paquet v2 ne doit pas être utilisé pour créer ces CSR.

### Valeurs concrètes pour la coordination V213

La CA persistante V213 existe déjà : **ne pas relancer `init` ni `configure` sur cette autorité**. Pour préparation et signature des outils v3, les répertoires non signés sont `out/v3-uri/pki` et `out/v3-uri/crl` ; le manifeste avant signature `out/v3-uri/manifest.sha256.json` a pour SHA-256 `5BA85442F647A81667F94F47135A74D2CA67157D17316ABCFF53E0DA246A251A`. La signature modifie les binaires et impose un nouveau manifeste. Les paquets antérieurs sont périmés pour les CSR clientes. Les répertoires `public`, `state` et `secret` doivent déjà exister ; `secret` doit appartenir à SYSTEM ou Administrateurs, sans héritage, et n'autoriser que ces deux SID en contrôle total. Protéger aussi `state` et le répertoire des binaires, et qualifier les accès du compte SCM à la clé CA avant le démarrage.

Exemple historique de paramètres génériques, ne pas rejouer sur la CA existante :

```powershell
$base = 'C:\ProgramData\KermariaVPN\V213'
$pki = "$base\pki\Kermaria.Pki.exe"
$root = "$base\public\v213-ca.der"
$registry = "$base\state\ca-registry.json"
$published = "$base\public\v213-ca.crl"
$url = 'http://10.254.213.1:18080/crl/v213-ca.crl'

& $pki init --profile PREPRODUCTION_CANDIDATE --key-name 'Kermaria-V213-CA' --cn 'Kermaria V213 Candidate CA' --days 365 --out $root --audit-out "$base\state\init-audit.jsonl" --operation-id ([guid]::NewGuid().ToString())
$pin = (Get-FileHash -Algorithm SHA256 -LiteralPath $root).Hash
& $pki configure --profile PREPRODUCTION_CANDIDATE --state $registry --issuer-sha256 $pin --crl-path $published --crl-url $url --crl-hours 1 --operation-id ([guid]::NewGuid().ToString())
& $pki renew --state $registry --operation-id ([guid]::NewGuid().ToString())
& $pki server-csr --profile PREPRODUCTION_CANDIDATE --policy ALLOW_QUIC_SERVER_DER --key-name 'Kermaria-V213-Server-QUIC' --cn 'KVP-V213-SRV' --out "$base\public\server.csr.pem" --secret-dir "$base\secret" --audit-out "$base\state\server-key-audit.jsonl" --operation-id ([guid]::NewGuid().ToString())
& $pki issue --state $registry --operation-id ([guid]::NewGuid().ToString()) --csr "$base\public\server.csr.pem" --out "$base\public\server.cert.pem" --kind server --subject-cn 'KVP-V213-SRV' --sans '10.254.213.1,v213-server.candidate.invalid' --days 90
```

Ces lignes sont des opérations distinctes : vérifier chaque code de sortie avant de continuer ; ne pas enchaîner après échec. La valeur `$pin` est publique mais doit être vérifiée et transmise par un canal de confiance. Le fichier `$base\secret\server-key.der` est privé et ne doit pas figurer dans les preuves ou le manifeste public. L'outil ne répare pas automatiquement les opérations partielles. La séquence ci-dessus ne prouve pas que la CA, le service ou Rust fonctionnent sur la cible.

Pour l'installeur SCM générique, les arguments de configuration correspondants sont les suivants ; `CheckpointPath` est obligatoire en plus des paramètres demandés :

```text
--urls http://10.254.213.1:18080
--Crl:ServiceName KermariaVpnCrlCandidate
--Crl:Route /crl/v213-ca.crl
--Crl:Path C:\ProgramData\KermariaVPN\V213\public\v213-ca.crl
--Crl:IssuerCertificatePath C:\ProgramData\KermariaVPN\V213\public\v213-ca.der
--Crl:IssuerSha256 <empreinte-publique-sha256-de-la-ca>
--Crl:CheckpointPath C:\ProgramData\KermariaVPN\V213\state\publication-checkpoint.json
--Crl:RenewEnabled true
--Crl:RenewExecutable C:\ProgramData\KermariaVPN\V213\pki\Kermaria.Pki.exe
--Crl:RenewStatePath C:\ProgramData\KermariaVPN\V213\state\ca-registry.json
--Crl:RenewWarningHours 1
--Crl:PollSeconds 15
```

La configuration du wrapper V2-12 doit pointer son `CrlPath` vers ce même chemin de CRL publique, sous réserve de son propre code et de sa qualification. Une révocation retire temporairement le fichier valide avant republication : le comportement du wrapper pendant ce retrait doit être coordonné et testé. Aucun changement d'horloge n'est nécessaire pour la qualification avec validité et seuil d'une heure.

Le service utilise `Crl__Path`, `Crl__IssuerCertificatePath`, `Crl__IssuerSha256`, `Crl__CheckpointPath`, `Crl__Route`, `Crl__ServiceName`, `Crl__RenewWarningHours`, `Crl__PollSeconds` et `ASPNETCORE_URLS`. Son nom SCM par défaut est `KermariaVpnCrlCandidate` ; toute surcharge doit correspondre exactement au nom déclaré par l'installeur. Pour le renouvellement local seulement : `Crl__RenewEnabled=true`, `Crl__RenewExecutable=<chemin-absolu-vers-Kermaria.Pki.exe>` et `Crl__RenewStatePath=<registre-absolu>`. L'intervalle de surveillance est configurable entre 5 et 3600 secondes. Pour une exploitation normale, choisir un seuil inférieur à la durée CRL ; pour l'essai explicitement demandé `CrlHours=1` et `RenewWarningHours=1`, le moniteur renouvellera dès sa prochaine vérification, sans modification d'horloge. Aucun résultat natif n'est encore observé.

Le hook [Install-CrlService.ps1](../server/pki/CrlService/Install-CrlService.ps1) prépare un service SCM `KermariaVpnCrlCandidate` en démarrage automatique, avec trois tentatives de reprise et compte LocalService par défaut ; `-RunAsLocalSystem` choisit explicitement SYSTEM. Il crée `appsettings.json` sans écraser de fichier existant et protège ce fichier pour SYSTEM, Administrateurs et lecture LocalService. Il ne démarre le service que si `-StartAfterInstall` est demandé. En cas d'échec partiel il conserve les objets pour inventaire, sans nettoyage automatique. Le répertoire des binaires, le certificat public, la CRL, le registre, la clé CA et le checkpoint exigent des ACL et une procédure de retour arrière séparées. Le hook n'a été contrôlé que par analyse syntaxique ; **ne pas l'exécuter avant GO et qualification de la cible**.

```powershell
.\Install-CrlService.ps1 -Executable <chemin-absolu-CrlService.exe> -CrlPath <chemin-absolu-crl> -IssuerCertificatePath <chemin-absolu-ca-der> -IssuerSha256 <empreinte-64-hex> -CheckpointPath <checkpoint-absolu> -ListenUrl <url-ecoute-explicite> -Route <chemin-http-explicite>
```

Pour une CA locale seulement, l'option `-RenewEnabled` exige aussi `-RenewExecutable` et `-RenewStatePath`. Vérifier au préalable les droits effectifs de LocalService sur la clé, le registre et la publication ; le hook ne les attribue pas et une CA hors ligne ne doit pas être supposée accessible.

## Vérifications indépendantes

```powershell
dotnet build server/pki/Kermaria.Pki/Kermaria.Pki.csproj -c Release
dotnet build server/pki/CrlService/CrlService.csproj -c Release
dotnet run --project server/pki/Kermaria.Pki/Kermaria.Pki.csproj -c Release --no-build -- selftest
dotnet run --project server/pki/CrlService/tests/Tests.csproj -c Release
```

`selftest` utilise une racine mémoire nommée `unit.CertRootFixture`, une clé CNG éphémère, des CSR et CRL de fixture et des fichiers temporaires de registre/checkpoint. Il vérifie l'émission en mémoire d'un certificat de fixture et sa chaîne, la signature CSR altérée, les numéros révoqués, le retour arrière CRL, la persistance/idempotence et le retrait de publication. Les tests du service couvrent signature, expiration, dates futures, empreinte, troncature et absence. Un essai HTTP local antérieur du sous-agent a observé 200 et 503 ; après le refus distinct documenté, aucun essai équivalent n'a été rejoué. Rien ici ne prouve SCM, mTLS, connectivité VPN ou fonctionnement sur les VM.

Pour construire ultérieurement des binaires Windows autonomes, sans installation :

```powershell
dotnet publish server/pki/Kermaria.Pki/Kermaria.Pki.csproj -c Release -r win-x64 --self-contained true -o <repertoire-outillage>
dotnet publish server/pki/CrlService/CrlService.csproj -c Release -r win-x64 --self-contained true -o <repertoire-service>
```

## Points bloquants avant qualification

- Autorisation et voie de contrôle pour les nouvelles VM, isolation effective, ACL, sauvegarde, restauration et procédure d'exploitation/rotation de la CA ; aucun déploiement autorisé à ce stade.
- Vérification native de CNG/store/SCM, atomicité et redémarrage après chaque interruption possible, concurrence HTTP/renouvellement/révocation, suivi des erreurs et audit indépendant. Les tests actuels ne couvrent pas l'émission ni l'installation réelles.
- Qualification de l'exception d'export serveur et de l'import Rust, intégration TLS et contrôle CRL frais lors des admissions et renouvellements de session. La présence d'un certificat installé ne prouve pas qu'un consommateur applique cette politique.
- Confirmation du comportement sur CRL périmée ou ancienne au premier démarrage, synchronisation horaire et protection des checkpoints et du registre contre suppression/restauration.
