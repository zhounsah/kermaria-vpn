# Cession VIP entre les deux invités Windows du banc Speed8

Ce banc `LAB_ONLY` utilise les composants du produit qui tiennent le journal d’autorité, obtiennent une preuve d’exclusion par mTLS, attribuent ou retirent l’alias Windows et ouvrent le frontal sous le permis vivant. Les tâches LocalSystem s’exécutent dans les deux invités identifiés. Les adresses de contrôle du banc sont conservées. Les alias `192.0.2.11`, `192.0.2.12` et `192.0.2.23` servent à la recette et sont soumis à des vérifications d’absence.

Chaque invité génère ses propres clés et sa CA de fixture. L’échange de fichiers du banc transporte les certificats publics et les listes de révocation publiées localement sur chaque invité. La preuve mTLS vérifie les noms, les usages, les empreintes et la chaîne avec révocation en ligne.

Le nœud a acquiert la VIP. Le nœud b tente de l’acquérir alors que a la détient, puis vérifie le relais vers a. Le nœud a retire la VIP et consigne la cession. Le nœud b acquiert l’époque suivante. Une sonde depuis a vérifie le relais vers b. Chaque sonde vérifie la réponse du moteur d’écho et l’adresse MAC lue par son invité, sur le commutateur privé. La recette concerne les sondes issues des deux nœuds. Un client externe indépendant et les connexions VPN installées ont leurs propres essais.

Depuis la racine du dépôt, publier la fixture en Release autonome `win-x64`.

```powershell
$banc = Join-Path (Get-Location).Path (".tmp/vip-handoff-" + [guid]::NewGuid().ToString("N"))
dotnet publish lab/ingress-vip-handoff/VipHandoffLab.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o (Join-Path $banc "bin")
& (Join-Path $banc "bin/VipHandoffLab.exe") --pki-self-test (Join-Path $banc "pki-self-test")
```

L’autotest vérifie le transport de preuve en boucle locale avec deux CA distinctes et leurs CRL. Le scénario à deux invités prépare ensuite le stockage du rôle avec l’ACL machine du produit.

Préparer une archive ZIP contenant uniquement `VipHandoffLab.exe`. Le lanceur `Invoke-Speed8VipHandoff.ps1` reçoit son chemin, son SHA-256, un UUID inédit, les chemins des deux identifiants protégés du banc et un chemin de rapport inédit. Il contrôle le commutateur, l’état de départ, les UUID invités, la carte, les routes et l’adresse de contrôle. Il confine les règles temporaires aux ports et adresses de recette et vérifie leur retrait. Les dossiers isolés conservent les résultats et diagnostics. Le verdict couvre le déroulé, l’absence des alias temporaires et le retour des deux invités à `Off`.

L’option `PreviousFailedRunId` réconcilie les tâches arrêtées et les règles du passage désigné après vérification de leur appartenance. En cas de délai dépassé côté hôte, une nouvelle session tente l’arrêt et le nettoyage des invités démarrés pour ce passage. Le rapport conserve les vérifications obtenues et le verdict `TIMEOUT`.

## Autorité du produit sous SCM

Avec `-ProductManagement`, ajouter à l’archive le véritable binaire commercial au chemin exact `app/Kermaria.ControlApi.exe`. Publier le projet de gestion en Release autonome `win-x64` pour ce scénario de laboratoire.

```powershell
dotnet publish server/control-api/Kermaria.CommercialHost/CommercialHost.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o (Join-Path $banc "app")
```

Chaque invité enregistre un service de gestion temporaire sous LocalSystem, avec une racine de données neuve et protégée. L’API est liée à sa seule écoute IPv4 de boucle locale et au PID SCM du produit. Le runner vérifie le refus anonyme, initialise le rôle et envoie les transitions avec le jeton d’administration local et un motif. Les deux identités locales sont créées dans le fournisseur CNG de la VM. Les deux CA du passage sont ajoutées temporairement au magasin de confiance de chaque invité. Le canal de preuve du produit vérifie la révocation avec les CRL publiées en boucle locale.

Le relais TCP et l’écho restent les composants de recette. Le mode exige l’absence du relais SCM et refuse un service de gestion préexistant. L’arrêt retire le service du passage, le jeton administratif, les certificats et les clés CNG. Le lanceur contrôle l’absence des services, du jeton et des certificats du passage avant l’arrêt des VM. L’enregistrement du frontal signé et l’installation MSI font l’objet d’une recette distincte.

## Réplication Configuration et retour du suiveur

Avec `-ConfigurationAuthority`, utiliser la même archive à deux exécutables. Le lanceur démarre l’API produit sous SCM dans les deux invités sans créer d’alias de recette. Le scénario configure le cycle de réplication à 1,5 s, initialise les deux journaux et vérifie deux écritures synthétiques limitées aux racines de ce passage.

A publie la révision 1. B la reçoit périodiquement et A confirme le condensat du réplica avant la cession. B acquiert l’époque 2 avec le même identifiant de transfert. Le lanceur fait arrêter le service de A et vérifie la fermeture de l’API et du port de preuve. B publie la révision 2 pendant cet arrêt. A redémarre avec la même racine et un nouveau PID, retrouve son rôle de suiveur et rattrape la révision 2. Les deux serveurs refusent une écriture périmée, sur A par le contrôle d’autorité et sur B par le contrôle de révision. Le scénario compare le condensat annoncé par l’API et les octets persistés dans les deux invités, y compris après arrêt des services.

## Perte du canal de preuve et redémarrage du titulaire

Avec `-AuthorityPartition`, utiliser la même archive à deux exécutables. Le mode active explicitement les rôles Configuration et VIP de recette et le profil `ADAPTIVE` avec reprise locale automatique. Les deux invités authentifient le canal de preuve au départ. Le lanceur ajoute ensuite une règle de blocage entrante par invité, limitée au pair, à l’adresse de contrôle, à la carte Speed8 et au port TCP de preuve. Il vérifie ces règles dans le magasin actif et mesure l’échec des connexions TCP depuis les deux côtés. Les API de gestion locales restent utilisables.

B tente d’acquérir chaque rôle et de publier une configuration pendant la coupure. A conserve ses permis vivants et le relais d’écho reste joignable depuis B. Le service de gestion de A est ensuite arrêté et redémarré pendant la coupure. Le runner vérifie le journal conservé, les permis absents, l’incertitude du heartbeat et les refus d’acquisition et d’écriture. Après retrait des règles, le runner attend le retour du heartbeat authentifié puis les deux permis à la même époque. Il vérifie l’alias, le relais d’écho et les deux couples d’audit `prepared` et `outcome`. L’unique acquisition manuelle de A se produit avant la partition. Le transfert d’autorité après perte d’un hyperviseur suit une recette distincte.

Le passage configure aussi une source Zabbix de recette sur une adresse de boucle locale, avec le jeton volontairement absent. À chaque contrôle de coordination, le runner vérifie `unavailable`, l’absence d’un échantillon daté et la poursuite des décisions sous contrôle du mTLS. La lecture du protocole Zabbix est testée séparément dans la suite commerciale.

Le passage déclare un fournisseur d’exclusion de recette sur une seconde adresse de boucle locale. La configuration contient une clé publique de fixture et l’identité TLS cliente est volontairement absente. Pendant la coupure, chaque route d’acquisition externe doit répondre `409`, avec un audit préparé et une issue `rejected-before-acquisition`. La preuve signée positive et la promotion sont testées sur des journaux locaux séparés.
