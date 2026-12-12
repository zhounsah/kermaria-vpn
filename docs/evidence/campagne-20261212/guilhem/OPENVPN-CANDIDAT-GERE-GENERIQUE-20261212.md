# OpenVPN Community · candidat de recette Windows

Le candidat utilise le Host, le courtier Kerberos/mTLS et les baux gérés existants. Un Host provisionné expose OpenVPN dans la console Web avec l’admission fermée. L’administrateur l’ouvre pour les nouvelles connexions. Côté client, l’Agent présente une connexion OpenVPN quand le profil géré dispose d’un plan protégé. Le client et la CLI utilisent la sélection du profil et l’opération ON habituelles.

## Construire la variante

Utiliser une version de recette attribuée par l’intégrateur et un répertoire neuf pour chaque paquet. Les paramètres habituels de signature et les intrants vérifiés du serveur et du client sont requis.

| Paquet | Entrée de construction | Sélection de la variante |
| --- | --- | --- |
| Serveur | `server/production-edition/msi/Build-Msi.ps1` | `-OpenVpnCommunityCandidate -SourceCommit <SHA de main>` sur `main`. Compilation hors ligne dans son propre répertoire Cargo. Le script refuse la publication et les autres variantes LAB simultanées. |
| Client | `windows/msi/production-client/Build-ProductionCandidate.ps1` | `-OpenVpnCommunityCandidate -SourceCommit <même SHA>`. Le parcours accepte un checkout détaché strictement propre d’un commit intégré à `main`. Le travailleur Kermaria entre dans le payload signé. |

Les MSI portent le suffixe `-x64-LAB-OPENVPN.msi`, le marqueur `KERMARIA_LAB_OPENVPN_CANDIDATE=1` et les identités de mise à niveau du produit actuel. Les deux scripts compilent les composants concernés avec `-p:KermariaOpenVpnCommunityCandidate=true`. Cette propriété ajoute `KVP_OPENVPN_CANDIDATE` et conserve les constantes produit existantes. La feature Cargo `community-worker` ajoute les opérations du travailleur et du générateur de profil dans `kvp-server-production.exe`. Le client construit `kvp-openvpn-client-worker.exe` depuis le manifeste propre de `crates/kvp-openvpn` avec la même feature.

Après vérification de la signature Windows, chaque constructeur extrait son MSI avec WiX. Le reçu `extraction-verification.json` associe l’identifiant MSI, le chemin d’installation et le SHA-256 de chaque fichier, ainsi que l’empreinte du binaire de maintenance. Côté serveur, l’extraction recoupe aussi le manifeste d’exécution et son CMS détaché. Côté client, l’extraction part de l’inventaire du payload signé. Le reçu couvre le conditionnement, et la preuve de connexion relève du banc Windows.

Le paquet OpenVPN Community, le pilote TAP-Windows6 approuvé, les certificats, les règles, les profils et le provisionnement relèvent de l’administrateur du banc. Sur une installation vierge, le service de passerelle natif requiert un enregistrement et un démarrage manuels. Les MSI standard ferment la sélection OpenVPN.

## Préparer le fournisseur et le client choisis

1. Établir le [courtage Managed Native](../../../../server/production-edition/msi/NATIVE-GATEWAY.md) sur un serveur autonome autorisé. Relire le hub, le sujet Kerberos réellement accepté, l’enrôlement mTLS du poste, la clé de signature des droits et les listes de révocation fraîches. Les deux écoutes de contrôle ont des ports distincts. Vérifier la validité du certificat serveur, les CA et les CRL sur cette fenêtre de recette. Choisir un droit réseau routes seules pour le premier essai.
2. Préparer un Host dédié avec `enabledProtocols` égal à `["openvpn"]`. Cette liste définit le fournisseur provisionné. Renseigner le sous-bloc IPv4 du tunnel dans les champs `ras*` du contrat Host, le NAT emprunté et les réservations approuvées. Le trajet emploie Community avec une carte TAP dédiée pour le tunnel IPv4 et laisse RRAS hors du rôle. L’inscription `openvpn-provider.json` se place dans `stateRoot`. Renseigner son SHA-256 dans `openVpnRegistrationSha256` du runtime.
3. Créer sur le serveur et le client une copie privée des travailleurs signés provenant de leurs MSI respectifs. Le chemin du serveur correspond à une copie de `engine/kvp-server-production.exe`. Le client emploie la copie du fichier `service/kvp-openvpn-client-worker.exe`. Épingler le SHA-256 des fichiers effectivement sélectionnés, avec propriétaire et accès réservés à SYSTEM et aux administrateurs et sans redirection. Vérifier également l’exécutable Community AMD64 et les quatre dépendances du paquet approuvé. Préparer une carte TAP Windows dédiée par rôle et vérifier son GUID, son identifiant PnP, sa MAC et l’absence initiale d’adresse IPv4.
4. Générer les octets du profil serveur par `kvp-server-production.exe --community-server-profile`. L’entrée est un JSON UTF-8 précédé de sa taille sur quatre octets non signés en ordre little-endian. Renseigner `listen` au format IPv4:port, `gateway`, `prefixLength`, le `tapGuid` sans accolades, `localCertificateThumbprint`, `clientCa` et `clientCrl`. Les fichiers publics portent `path` et `sha256`. L’opération renvoie les octets bruts du profil sur stdout. Conserver ces octets dans le fichier privé `profileFile`. Le worker compare le profil exact au plan avant de lancer Community.
5. Pour le client installé, placer `openvpn-provider-<id-du-profil-de-base>.json` dans le répertoire de profils protégé `%ProgramData%\KermariaVPN\Client`. Le profil de base sélectionne le même hub et comporte l’origine Kerberos. Le client doit disposer du certificat machine avec sa clé dans le magasin Windows et du fichier de confiance gérée `update-config.json`. Le plan pointe vers la copie privée du worker et le répertoire privé existant de travail. Les identités et droits effectifs sont vérifiés dans les enveloppes du courtier au moment de la connexion.

| Inscription ou plan JSON | Champs camelCase |
| --- | --- |
| Serveur | `workerExecutable`, `workerSha256`, `package`, `profileFile`, `listen`, `listenPort`, `tap`, `clientCa`, `clientCrl` |
| Client | `workerExecutable`, `workerSha256`, `package`, `tap`, `machineCertificateThumbprint`, `serverCa`, `serverCrl`, `workRoot` |
| `package` | `executable`, `imageSha256`, `opensslCryptoSha256`, `opensslTlsSha256`, `pkcs11Sha256`, `vcRuntimeSha256` |
| `tap` | `interfaceId`, `pnpInstanceId`, `macHex` |
| CA et CRL publiques | `path`, `sha256` |

## Activer, observer et fermer

1. Une fois la baseline et le Host démarrés explicitement par l’administrateur, ouvrir **Protocoles VPN → Passerelle native**. Attendre la confirmation du moteur et vérifier qu’OpenVPN est provisionné et décoché sur ce nouveau Host. Tester un refus d’admission dans cet état. Cocher **OpenVPN**, puis **Appliquer** et relire la nouvelle révision.
2. Depuis la session Windows du sujet autorisé, choisir la connexion OpenVPN du bon serveur et hub, puis **ON**. La CLI équivalente utilise `Kermaria.ServiceHost.exe --client profiles` puis `Kermaria.ServiceHost.exe --client on <id exact>` sans option de couche. Le fournisseur établit un tunnel IPv4 L3. `--client status` et, avec les droits prévus, `--client diagnostics` relisent l’état du service. L’acceptation de la commande ON précède l’admission effective.
3. Contrôler le pair Community, le PID/FILETIME, le CID/KID et le GUID/LUID du TAP. Vérifier successivement la règle WFP de bootstrap et la confirmation mTLS via le TAP avant le permis de données. Envoyer des données utiles dans les deux sens et comparer les empreintes reçues. Exercer les refus de certificat, de stage, de destination et de droit. [Événements de phase](OPENVPN-WINDOWS-PHASES-NATIVES-20261212.md)
4. Retirer un droit durant un transfert et relever la coupure du bail. OFF ou `--client off` ferme la connexion et permet de relever le retrait des filtres, du processus, des routes et de l’adresse appartenant au bail. Une fois le bail fermé, décocher OpenVPN depuis le Web et relire l’état désactivé. Conserver les preuves d’échec et de restitution dans le périmètre privé du banc.

## État de vérification

Sur Windows, les publications autonomes x64 des cinq composants .NET concernés et les compilations Rust nécessaires ont réussi. Les fichiers déclarés par le runtime des cinq composants sont présents. Les deux travailleurs Rust importent des bibliothèques Windows et UCRT. L’opération de rendu Windows a produit les octets attendus et refusé un GUID vide, un sous-réseau d’écoute identique au tunnel et un préfixe /31. La recette d’activation et des refus du Host passe sur fixtures, avec 170 assertions candidat et 169 standard. Les contrats du client vérifient le choix et la disponibilité sur profil provisionné, puis l’affichage du transport observé.

Le vérificateur d’extraction commun reproduit l’association de 2 396 fichiers du MSI serveur standard 1.0.74 et de 1 118 fichiers du MSI client standard 1.0.26. Des fixtures propres aux deux variantes Community couvrent le marqueur erroné, le binaire de maintenance différent et les octets extraits altérés. La preuve du tunnel et les reçus de la paire Community signée restent à produire.
