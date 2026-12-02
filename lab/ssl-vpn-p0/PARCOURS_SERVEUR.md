# Recette P0 — premier accès SSL-VPN sur serveur vierge

Préparation documentaire du 2 décembre 2026. Cible : MSI serveur 1.0.49 et client 1.0.14 sur invités Windows isolés. Aucun scénario natif n'a été exécuté dans cette sous-tâche. Les actions ci-dessous sont à réaliser par l'opérateur du banc après vérification de l'identité des invités et du checkpoint initial.

## Paquets à identifier avant transfert

| Rôle | Chemin dans le dépôt | SHA-256 |
| --- | --- | --- |
| Serveur | `Releases/Serveur/1.0.49/Recette-interne/Kermaria-VPN-Server-1.0.49-x64.msi` | `3A3E0A5E476ADEF3534530C667600C92B0633334D748C30BD63714D700AF980E` |
| Client | `Releases/Client/1.0.14/Recette-interne/Kermaria-VPN-Client-1.0.14-x64.msi` | `ABF6CF4124D18F82D046B1B0035E30BA4AD6FB93A84DCDFA0D210D55139CC017` |

Le 2 décembre, `Get-FileHash -Algorithm SHA256` et `Get-AuthenticodeSignature` sur les copies locales ont donné ces empreintes et `Valid` pour chaque signature, sans certificat d'horodatage. Répéter sur les copies reçues par les invités et relever séparément la confiance du signataire sur ceux-ci. La provenance du serveur donne `EMPTY_WITH_LOCAL_ADMIN_WIZARD`, `receiptRequired: false`, `domainRequired: false` et `nativeTestsPerformed: false`.

Le script historique `lab/first-qualification/Invoke-FirstQualification.ps1` est destiné à un autre paquet : il impose `KVP-MCTRL-LAB` ou `KVP-SPEED8-CLI`, un exécutable signé spécifique, un reçu et la version `1.0.0`. Il ne pilote pas les MSI ci-dessus. Ne pas modifier ses contrôles ni réutiliser ses reçus pour ce banc.

## Données à préparer sur le banc privé

1. Une adresse d'écoute IPv4, un port TCP libre, le nom DNS du certificat et les adresses sources clientes autorisées. Le plan du banc et sa résolution DNS ou équivalent sont fournis par son opérateur. Les profils exportés contiennent l'IPv4 de connexion et le nom DNS du certificat.
2. Un certificat serveur valide doté d'une clé privée CNG utilisable par le service, avec nom DNS correspondant et point de distribution de révocation HTTP. Prévoir la racine publique DER et une CRL valide accessible depuis les invités qui doivent la vérifier. Vérifier également l'horloge des invités et la durée de validité de la chaîne et de la CRL. Une racine et un service CRL de recette sont à fournir par la filière autorisée ; aucune clé ni aucun mot de passe ne doit être placé dans Git.
3. Dans l'assistant, le parcours « Demander un certificat serveur » permet de créer une CSR, la faire signer par l'autorité de recette puis importer le certificat correspondant. La clé privée reste sur le serveur. L'import vérifie la chaîne et requiert que l'autorité directement émettrice soit approuvée et qu'un point HTTP de révocation soit présent. Sinon sélectionner un certificat admissible du magasin machine. La sélection seule n'établit pas l'accès CNG, contrôlé au démarrage.
4. Choisir les identifiants de l'organisation, du hub, de l'utilisateur, le VLAN et les droits. Pour L2, prévoir un segment Ethernet et un service DHCP de recette si le scénario utilise DHCP. Pour L3, le contrat d'export exige une interface de routeur et un voisin associé à l'identité sur un réseau IPv4 `/30`. La disponibilité du parcours graphique complet L3 sur ce MSI reste à constater.

## Parcours interactif serveur

1. Installer le MSI serveur depuis une session administrateur. À la fin de l'installateur, conserver l'option « Configurer le port, créer mon accès et ouvrir la console ». L'exécutable est installé sous `%ProgramFiles%\Kermaria VPN\Server\setup\Kermaria.Server.Setup.exe` si l'assistant doit être ouvert manuellement. Choisir un port local disponible et un identifiant administrateur valide, puis saisir un mot de passe de 12 à 128 caractères dans l'interface. L'assistant utilise `http://127.0.0.1:<port>` et vérifie `/api/v1/product` après démarrage de `KermariaVpnServerManagement`.
2. Se connecter localement à la console. L'accueil propose « Configurer mon premier VPN » lorsque le mode de gestion du moteur le permet. Nommer explicitement l'organisation et le hub puis enregistrer. L'assistant moteur s'ouvre après création guidée.
3. Dans « Configurer et installer le moteur VPN », choisir « Compte du hub ou Active Directory » et « Connexion des comptes sans certificat client ». Renseigner IPv4 d'écoute, port TLS/TCP et filtre des pairs le cas échéant. Sélectionner le certificat serveur préparé. Pour une installation sans autorité existante, la protection locale initiale est créée pendant le parcours d'installation. Le choix de garde locale est affiché et ne prouve pas une garde indépendante contre la restauration du serveur entier.
4. Confirmer l'installation et le démarrage du service moteur. Relever le résultat `engineVerified` et l'état `Running`, la configuration et la politique observées dans les diagnostics. Une configuration préparée ou un service démarré sans cette observation ne valide pas l'application. L'option de renouvellement automatique est cochée par défaut dans la source ; lire et choisir explicitement son comportement pendant la recette.
5. Continuer vers le réseau du hub. Dans « Réseau des comptes locaux », choisir le VLAN et, si nécessaire, « Créer le segment Ethernet si ce VLAN est libre, lors de l'activation du premier compte ». Enregistrer. Dans la gestion des comptes, créer un utilisateur de type Password, saisir son mot de passe dans le formulaire et choisir explicitement ses droits L2/L3 ou ceux d'un groupe. Aucun certificat client n'est requis pour ce type d'authentification.
6. Demander l'application des droits depuis la gestion du hub, confirmer la revue affichée et relever son résultat. La réponse de confirmation peut indiquer `serverApplication: pending` : relire l'état effectif du moteur et comparer organisation, hub, utilisateur, modes, révision et empreinte de politique. Une publication seule n'est pas une preuve d'application. Les transitions peuvent interrompre les sessions et nécessitent une confirmation interactive.
7. Depuis le compte, « Exporter le profil VPN » une fois pour chaque mode autorisé. Choisir le mode, l'adresse IPv4 joignable, le nom DNS du certificat et le nom d'adaptateur client. Fournir, si nécessaire, la racine DER et le point CRL HTTP figurant dans le certificat. Conserver les deux fichiers sous des noms distincts et vérifier leur origine par un canal convenu. Le fichier est un JSON `Mode: ACTIVE_CANDIDATE` avec un seul objet `Profiles`.

## Contrats de diagnostic utiles

Ces routes sont protégées par la session administrateur, les contrôles d'origine et les contrôles de révision/revue. Leurs mutations suivent le parcours interactif existant. Ne pas fabriquer ni rejouer une confirmation.

| Observation ou action | Route ou contrat |
| --- | --- |
| État de la console et connexion | `GET /api/v1/product`, `POST /api/v1/admin/login`, `GET /api/v1/admin/session` |
| État du moteur et préparation | `GET /api/v1/engine-setup/provision/info`, `POST /api/v1/engine-setup/provision/prepare`, puis `/install` |
| Protection initiale | `POST /api/v1/engine-setup/initial-protection` avec `organizationId`, `expectedConfigurationRevision`, `confirmLocalCustody: true` |
| Autorités et publication | `GET /api/v1/policy-authoring/state`, `POST /api/v1/policy-authoring/local-rights/prepare`, puis `/confirm` |
| Reprise de transition | `GET /api/v1/engine-setup/policy/recovery` |
| Export du compte | `POST /api/v1/hubs/{organization}/{hub}/users/{identity}/profile` |

La requête d'export comprend `mode` (`l2` ou `l3`), `serverAddress`, `serverName`, `adapterName`, et éventuellement `externalPort`, `rootCertificateDerBase64`, `revocationListUrl`. Le code vérifie compte actif, droit effectif, liaison de politique et grant observé du moteur. `profile_access_not_applied` indique que ces éléments ne concordent pas. `profile_network_not_supported` indique l'absence de segment L2 ou, en L3, de routeur et voisin `/30` adéquats. Les erreurs `profile_server_name_mismatch`, `profile_server_chain_unverified` et `profile_revocation_url_unavailable` ciblent respectivement le nom, la chaîne et le point de révocation.

Lors de l'export, le code de construction de chaîne utilise `X509RevocationMode.NoCheck` et sélectionne un point HTTP du certificat. Cette vérification de chaîne ne prouve pas que le client a téléchargé ni validé la CRL. La disponibilité et la révocation effective sont à éprouver lors de la connexion native.

## Côté client et preuves à collecter

Installer le MSI client sur l'invité Windows 11 vierge. L'import commercial demande un administrateur élevé, la revue du profil et l'approbation explicite. L'URL CRL peut être demandée si nécessaire. L'import ne crée pas de droit et ne lance pas une connexion. Vérifier ensuite que l'utilisateur standard possède l'accès prévu au service, sélectionner le profil dans le mode simple et se connecter avec le compte Password.

Conserver hors secrets la date, version et empreinte des MSI, identité et OS des invités, preuve d'isolation, capture de l'assistant, valeurs publiques de configuration, état de la politique et de son application, codes d'erreur, noms et empreintes des profils, événements de connexion et traces de trafic. Après révocation et reconnexion, comparer les décisions et le trafic effectif. Relever les routes et paramètres réseau avant connexion et après déconnexion. Les mots de passe, clés privées, jetons de session et journaux contenant des secrets restent hors preuves partagées et hors Git.

Sources principales : `server/production-edition/Setup/Program.cs`, `server/production-edition/msi/Package.wxs`, `server/web/src/EngineConfigurationWizard.tsx`, `ServerManager.tsx`, `HubPasswordNetwork.tsx`, `HubAccountEditor.tsx`, `HubProfileExport.tsx`, `policyTransition.ts`, `server/control-api/Kermaria.ControlApi/CommercialHubProfileExport.cs`, `docs/IMPORT_PROFIL_COMMERCIAL_20261119.md` et provenance des MSI. Les fichiers serveur cités sont identiques entre le commit de provenance `34315951c3c18de10de7a5b14059dfaa66dfa276` et le HEAD vérifié pour les composants principaux du parcours ; les résultats d'installation restent à observer sur les paquets.
