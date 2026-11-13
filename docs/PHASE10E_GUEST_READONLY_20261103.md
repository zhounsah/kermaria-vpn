# Phase 10E — relevé invité indépendant en lecture seule

**Complément du 4 novembre à 00:19 :** un [nouveau relevé ciblé A/B](../lab/evidence/phase10-realdata-trial/overnight-guest-ab-20261104.md) a réussi. L'erreur `Classe non valide` provient de `Get-NetNat` dans les deux invités ; elle ne prouve aucune absence de NAT. Les états A/B décrits comme inconnus ci-dessous sont ceux de la première collecte du 3 novembre. A possède un pilote Scaffold, B aucun composant Kermaria observé ; le NO-GO 10E demeure.

Relevé du 3 novembre 2026, heures locales Europe/Paris (UTC+01:00), depuis RDC-07 sous le profil courant, via PowerShell distant sur `KERMARIA-SRV-01.home.bzh`, puis PowerShell Direct par VMId. Observation ponctuelle, sans garantie d'état futur. **Décision 10E : BLOQUÉ / NO-GO** : l'accès à A et B est incomplet, le chemin indirect n'est pas exclu et ce relevé ne valide ni 10D ni le transport Ethernet 10E.

## Source et périmètre

- `main` du dépôt principal : `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`, trois chemins RX non suivis préexistants. Branche `lab/p10-realdata-trial-01` : `a8b78f72db5ad5a93e67cafb01dc9b3f0112bcc6`, arbre propre à la lecture initiale ; cette valeur remplace le HEAD de départ historique `58ffeaf` de l'objectif.
- Ce worktree indépendant part de `79ce0189253ed83b71ef3a1d74675806cfcbe636`, commit de préparation 10E, et contient son propre commit de relevé. Aucun changement au rapport principal ou à `docs/ETAT_IMPLEMENTATION.md`.
- Aucun ping, activation de trafic KVP, création de VM/checkpoint, reboot, installation ou retrait de pilote, modification de réseau ou de production. Les fichiers DPAPI existants ont été importés localement comme `PSCredential`, transmis en mémoire à PowerShell Direct et jamais imprimés ni archivés. Aucun accès alternatif après les échecs invités.

## Hôte Hyper-V : identités et attaches

Collecte du 03/11/2026 23:53:11–23:53:38 +01, code applicatif 0 : `Get-VM -Id` pour les trois GUID, puis `Get-VMNetworkAdapter` par objet VM, `Get-VMSwitch` par nom et `Get-VMNetworkAdapter -All` filtré sur ces switches. Les trois VM étaient `Running`.

| Rôle | VM / VMId | Attaches Hyper-V observées |
|---|---|---|
| A | KVP-P10-NDIS-TEST-01 / `d581af1b-7270-4374-a5db-fe4f71283374` | Carte réseau → `vSwitch-KVP-P10-NDIS-TEST` |
| B | KVP-P10-CLIENT-B / `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | Carte réseau → `vSwitch-KVP-P10-B` |
| Serveur | KVP-P10-SERVER / `c31f4734-7a60-4851-8925-a4c70175a0e1` | Carte réseau → TEST ; KVP-Control-B → B |

TEST : ID `b1d46dbf-e293-474a-a455-07abfa885d3d`, `Private`. B : ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`, `Private`. Les quatre raccordements du tableau sont les seuls renvoyés par le filtre hôte sur ces deux switches. Cela ne prouve pas l'absence de pont, relais applicatif ou autre chemin indirect dans les invités.

Première collecte hôte 23:52:37–23:52:55 : code applicatif 1, paramètre `VMId` indisponible pour la commande d'adaptateur de cette version ; relevé incomplet, conservé. La seconde emploie les objets VM. Les codes sont ceux du collecteur, pas des codes natifs Hyper-V ; le processus PowerShell a terminé avec code 0 après traitement des exceptions.

## Invité serveur

Lecture du 03/11/2026 23:54:05–23:54:32 +01, code collecteur 0 ; nom invité rapporté `WIN-A23GHFAEL9P`. L'association au VMId résulte de PowerShell Direct ciblé par GUID et des MAC Hyper-V correspondantes, pas du nom d'hôte invité.

- `Ethernet`, index 3, MAC `00-15-5D-00-D4-4A` : `198.18.10.1/24` et IPv6 lien local ; `Ethernet 2`, index 5, MAC `00-15-5D-00-D4-4B` : `198.18.20.1/24` et IPv6 lien local. Les deux sont `Up`. Les autres cartes recensées sont absentes ; voir la preuve pour l'inventaire complet.
- `Get-NetRoute` retourne 23 routes IPv4/IPv6 : routes connectées pour les deux /24, lien local IPv6 et loopback/multicast, sans route par défaut IPv4 ou IPv6 dans la réponse. Le tableau intégral est archivé.
- `Get-NetIPInterface` indique `Forwarding Disabled` pour IPv4 et IPv6 sur les deux cartes et loopback. `Get-NetNat` ne retourne aucun objet. La recherche de binding `bridge|ms_bridge` et de périphériques dont le nom contient `bridge|pont` ne retourne rien. Ces indicateurs limités ne prouvent pas l'absence de relais logiciel ou d'autres formes de pont/NAT.
- `RemoteAccess` est arrêté et désactivé ; `SharedAccess` est arrêté, démarrage manuel. Les recherches sur le nom `Kermaria` ne retournent aucun service Windows, service pilote ou périphérique PnP présent. Elles ne prouvent pas l'absence d'un processus serveur autonome ou d'un composant portant un autre nom.
- Chaque section renvoie code 0 et ses données dans le JSON. Limite méthodologique : le collecteur intercepte les exceptions mais n'impose pas explicitement `-ErrorAction Stop` sur chaque cmdlet exécutée dans les blocs de section ; une erreur non terminante éventuellement émise ne serait pas nécessairement reflétée dans ce code. Une liste vide doit donc rester une observation, pas une preuve exhaustive d'absence.

## A et B : accès non obtenu

Les fichiers DPAPI correspondant aux trois rôles existaient et leur import n'a pas levé d'exception. Tentatives A et B du 03/11/2026 23:54:05 à 23:54:21 / 23:54:20 +01 : **code collecteur 1**, message `Classe non valide`. L'exception n'identifie pas assez précisément l'étape en échec entre contrôles Hyper-V et invocation Direct : ne pas attribuer l'échec à un mot de passe ou à un invité précis. Aucun inventaire invité exploitable n'a été reçu pour A ou B : cartes, routes IPv4/IPv6, forwarding, bridge, NAT, service et pilote y restent **NON OBSERVÉS**. Pas de contournement ni nouvelle tentative.

## Preuves archivées

Fichiers sous `lab/evidence/phase10-realdata-trial/` ; SHA-256 calculés localement après écriture :

| Fichier | SHA-256 |
|---|---|
| `overnight-10e-guest-host-20261103.json` | `7B416EB724FA52898D790B6CF4AA3D12EE1BF3E0F8D376075EEB5554D7D94A78` |
| `overnight-10e-guest-host-retry-20261103.json` | `4995FCFCC9C4C39C7C67ADA3DC8B81DFEBDE47E574DDA1CD55CBADCC86135EF6` |
| `overnight-10e-guest-A-20261103.json` | `B2D11899B6F89290F6A083AAD330975967361E11AE61BE890878382E8FDF7C9D` |
| `overnight-10e-guest-B-20261103.json` | `DE620B7C7C2F9E79C96C721AA86A4D0186F5C1C070C82662E159C6CC37F966E9` |
| `overnight-10e-guest-SERVER-20261103.json` | `6E515DDA3269A01D3F79547C57C6F4D05970C57FB46B20715412B085874B9C2E` |

JSON issus de la sérialisation des réponses PowerShell distantes ; les valeurs d'énumération comprennent les clés `value` et `Value` sensibles à la casse. Les horloges des systèmes n'ont pas été comparées ; les données ne sont ni signées ni une capture réseau. Les relevés ne démontrent ni isolation de bout en bout, ni restauration, ni compatibilité HVCI/Server 2025. Aucun contrôle actif de chemin direct n'a été réalisé. Le prochain blocage précis est l'obtention d'un relevé invité fiable pour A et B après diagnostic autorisé de l'erreur, sans préjuger de son origine.
