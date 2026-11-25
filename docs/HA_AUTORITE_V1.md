# Autorité durable des rôles HA V1

## Rôles et périmètre

Le registre `HaRoleAuthority` maintient deux journaux indépendants dans le répertoire protégé du nœud. `Configuration` couvre le rôle `CONFIG_LEADER` et `IngressVip` le rôle `INGRESS_LEADER`. La préférence VPN reste un choix de routage fondé sur la santé des moteurs. Les deux autorités peuvent appartenir à des nœuds différents.

L'administrateur doit définir la même génération de cluster et les mêmes propriétaires initiaux sur les deux nœuds. Chaque journal lie cette configuration aux identités des deux nœuds dans leur orientation locale. L'initialisation de chaque rôle est explicite. L'ouverture d'un journal absent échoue. Une génération changée exige une transition de configuration distincte.

Chaque événement est ajouté à la chaîne SHA‑256, avec une écriture forcée sur disque. Le lecteur contrôle l'ensemble de la chaîne et la légalité des transitions. Une ligne incomplète, une corruption ou une identité différente bloque l'accès. Le permis local est un fichier protégé maintenu ouvert en exclusivité par le processus. La présence du fichier après un redémarrage ne lui confère aucun droit.

## Cession coopérative

| Étape | Garantie |
| --- | --- |
| Acquisition ou reprise | Le candidat obtient une preuve fraîche du pair authentifié. Le défi lie le cluster, la génération, le rôle, le nœud, l'époque exacte et un nonce aléatoire. Le candidat vérifie à nouveau son journal avant de remettre le permis. |
| Opération protégée | Le permis vivant et le dernier état durable sont vérifiés sous verrou pendant l'opération synchrone. |
| Début de cession | L'ancien titulaire consigne `Fencing` avec un identifiant de transfert. Le permis local est consommé. Une interruption laisse le rôle en attente d'exclusion. |
| Fin de cession | L'intégrateur vérifie l'effet réel d'exclusion. La validation du même transfert consigne `Released` vers le pair à l'époque suivante. Une répétition vérifiée conserve la même époque. |
| Activation du receveur | Le pair exige la preuve correspondant à sa nouvelle époque et à son défi. La cession de retour suit le même protocole à l'époque suivante. |

Le transport dédié utilise TLS 1.3 mutuel et l'ALPN `kermaria-ha-role-evidence/1`, avec nom serveur, pin serveur, pin du client pair, chaîne et révocation vérifiés. Le marqueur `KHAPRF1!` précède une demande de lecture JSON cadrée par quatre octets de longueur en ordre réseau, limitée à 4 096 octets. La réponse cadrée contient une preuve, une image de réplication ou une longueur nulle en cas d'indisponibilité. Le registre vérifie la correspondance exacte avec son propre défi avant d'accepter une preuve d'autorité.

## Autorité de la VIP d’entrée

Le bloc facultatif `ingressVip` de `configuration-ha.json` définit `serviceAddress`, `prefixLength` et `interfaceId`. Les deux nœuds utilisent la même IPv4 et le même préfixe. Chaque nœud sélectionne son interface locale. La VIP doit être distincte des adresses du canal mTLS. L’inscription locale conserve une empreinte de l’adresse, du préfixe et de l’interface dans le répertoire protégé du journal. Un changement de cette liaison ou le retrait de l’option après inscription bloque les opérations. L’installation vierge laisse ce rôle et l’alias inactifs.

Les commandes administratives utilisent le préfixe `/api/v1/ha/ingress-vip`. Le GET expose séparément le journal, le permis vivant et l’observation Windows. Les commandes POST exigent une session administrateur et `X-Change-Reason`.

| Route sous le préfixe | Effet |
| --- | --- |
| `/initialize` | Vérifie l’absence sur l’hôte puis inscrit le rôle local. |
| `/acquire` | Obtient une preuve mTLS liée à la VIP et à l’époque avant d’attribuer l’alias dans `ActiveStore`. |
| `/release` | Consigne `Fencing`, consomme le permis et retire l’alias exact. La disparition vérifiée permet seule de consigner `Released`. |
| `/finish-release/{transfer}` | Reprend le retrait pour la cession exacte. Une libération déjà consignée ne déclenche qu’une nouvelle vérification d’absence. |

Les consoles Web et Windows proposent la vue **VIP d’entrée** en mode `configuration-history` lorsque la session administrateur annonce `ingressVipAdministrationEnabled: true`. La vue présente séparément l’alias observé par Windows, le permis local, l’autorisation publiée du frontal et l’écoute locale du canal de preuve. La cession avertit de la fermeture des sessions actives. Si un refus `409 ingress_vip_transition_refused` laisse le journal en phase `Fencing`, la reprise utilise l’identifiant de transfert lu dans ce journal. Le serveur renvoie `503 ingress_vip_observation_unavailable` si l’observation échoue.

La preuve d’exclusion vérifie l’absence de l’adresse dans `ActiveStore` et `PersistentStore` sous les gardes du journal et du permis. Une attribution réussie requiert un alias unique, manuel, `SkipAsSource`, sur l’interface statique et au préfixe configurés, dans l’état `Preferred`. Le retrait cible le même alias, y compris lorsqu’une erreur l’a laissé dans un état inutilisable. Un échec de retrait laisse `Fencing` et bloque la promotion du pair. Une fermeture normale retire l’alias sous le permis local et conserve le titulaire durable. Après un arrêt brutal, le journal ne réactive aucun permis. Une absence de réponse ne prouve pas l’exclusion.

Le frontal de la VIP utilise `vipAuthority` dans sa configuration protégée. Ce bloc contient `authorityDirectory`, `clusterId`, `generation`, `localNode` et `prefixLength`. `authorityDirectory` désigne le répertoire local `configuration-ha-authority`. Le relais écoute sur l’adresse VIP explicite. La préparation, l’enregistrement et le démarrage refusent une écoute couvrant la VIP si sa portée ne correspond pas. L’acquisition vérifie également la configuration et l’attribution de tout relais produit déjà enregistré sur le nœud.

Après attribution et observation de l’alias, le titulaire publie l’autorisation du frontal sous un verrou Windows lié à son processus. L’activation comporte une valeur aléatoire propre à cette acquisition. Le frontal attend en veille tant qu’il ne peut pas vérifier ce verrou et la portée de l’activation. Un service en veille peut être déclaré démarré par SCM. L’écoute TCP effective est observée séparément. Le frontal vérifie l’activation avant la sélection et la connexion du moteur, puis avant le relais des données. La cession ferme l’autorisation avant le retrait de l’adresse. La disparition de l’activation arrête l’écoute et les sessions du frontal VIP concerné. Une activation fraîche permet une nouvelle écoute. Les relais directs configurés hors VIP suivent leur cycle indépendant.

La recette locale vérifie la lecture Windows en mode passif avec une adresse TEST-NET-1. Les effets d’attribution et de retrait du scénario mTLS sont fournis par des fixtures. Le verrou Windows est testé sur deux processus, y compris après arrêt brutal du détenteur. La boucle TCP vérifie la veille, le passage d’octets sous activation, la fermeture à la révocation et la remise en écoute. Ces essais utilisent un répertoire de fixture et des sockets de boucle locale.

Le 25 novembre, une recette de composant a exercé l’alias réellement attribué sur l’unique carte Hyper‑V du client Speed8. La fixture `lab/ingress-vip-native` compile les sources utilisées par le produit pour l’alias Windows, l’admission et le frontal. Elle a observé l’absence initiale, attribué l’IPv4 TEST-NET-1, relayé un aller-retour TCP dans le même invité, puis fermé la session à la révocation pendant que l’alias restait présent. Après retrait, les magasins actif et persistant contenaient zéro occurrence de cette adresse. [Preuve sur un invité](evidence/vip-native-speed8-20261125/report.json)

La fixture `lab/ingress-vip-handoff` a exercé le journal, la preuve mTLS, l’alias et le frontal sur deux invités Windows distincts du commutateur privé Speed8. A a détenu la VIP à l’époque 1. B a reçu un refus d’acquisition encadré par des échanges authentifiés, puis un octet d’écho de A via la VIP. A a fermé l’admission, retiré l’alias et consigné la cession à l’époque 2. B a ensuite activé la VIP et le frontal à cette époque, avec le même identifiant de transfert. La sonde issue de A a reçu l’octet d’écho de B. Les lectures ARP depuis l’invité opposé à chaque étape ont confirmé les MAC attendues. Les alias, règles et tâches temporaires ont été retirés, puis les deux VM sont revenues à `Off`. Les preuves sur deux services produit installés, depuis un client ARP indépendant, pour le trafic L2/L3 et en cas de panne d’un hyperviseur restent ouvertes. [Preuve sur deux invités](evidence/ingress-vip-handoff-20261125/report.json)

Le mode `ProductManagement` a rejoué la cession avec le service `KermariaVpnServerManagement` du produit enregistré temporairement sous SCM sur chaque invité. Les écoutes HTTP de boucle locale ont été associées aux PID des deux services. Une requête anonyme a rendu `401`. Les commandes authentifiées ont initialisé le journal et obtenu un `409 ingress_vip_transition_refused` sur B pendant la détention par A. Le produit a ensuite publié la cession et le permis de B avec le même identifiant de transfert. Les sondes TCP sont passées via le relais de recette dans un processus distinct, sous contrôle du verrou d’admission des services. Les certificats et les clés de recette, le jeton administratif, les services et les alias ont été retirés. Les deux VM sont revenues à `Off`. Cette recette couvre le service de gestion et la preuve mTLS du produit. Le relais installé via le paquet signé, le client indépendant et les flux VPN L2/L3 restent à qualifier. [Preuve des autorités sous SCM](evidence/vip-management-scm-20261125/report.json)

### Partition du canal de preuve

Le mode `AuthorityPartition` active les rôles Configuration et VIP dans les deux services de gestion. Le banc authentifie le canal mTLS avant l’essai, puis bloque uniquement TCP/49473 entre les deux adresses de contrôle sur leurs cartes Speed8. Avec le canal inaccessible dans les deux sens, le suiveur B garde ses journaux à leur état initial. Ses demandes d’acquisition des deux rôles et son écriture sont refusées par l’API. A conserve alors ses permis vivants et B reçoit encore un écho via le relais de recette.

Le service SCM de A est arrêté puis redémarré pendant la coupure. A retrouve ses journaux à l’époque 1 avec les deux permis absents et la VIP retirée. Ses demandes d’acquisition et son écriture restent refusées. Après le retrait vérifié des règles et le retour du mTLS, A retrouve les deux permis à la même époque avec une preuve fraîche. L’essai couvre le refus conservateur sur perte du canal de preuve et la reprise à froid sur les deux invités du même hôte. Les profils d’arbitrage configurables et la perte d’un hyperviseur restent à qualifier. [Rapport de partition SCM](evidence/authority-partition-scm-20261125/report.json)

## Préférence locale du frontal TCP

La configuration du frontal peut activer `dynamicPreference: true`. Dans ce mode, le service exige le SHA-256 de sa configuration et charge une préférence protégée dans le répertoire de cette configuration. L’administrateur doit enregistrer une préférence avant les premières nouvelles connexions. Une configuration avec le réglage désactivé conserve `preferredBackendId` comme préférence statique.

L’API administrateur `GET /api/v1/engine-setup/ingress/relay/preference` retourne la préférence enregistrée, sa révision, le périmètre de l’enregistrement du frontal et les identifiants de moteurs autorisés. Le `PUT` sur cette route attend `baseRevision`, `preferredBackendId`, une clé UUID `key`, `expectedScope` et le motif `X-Change-Reason`. La première révision est attendue depuis une lecture à la révision zéro. La répétition exacte de la dernière commande peut récupérer le résultat enregistré. Les conflits de révision, de clé ou de périmètre arrêtent la commande.

La vue **Préférence du frontal** est disponible dans les consoles Web et Windows si la session administrateur annonce `ingressPreferenceAdministrationEnabled` en mode `configuration-history` ou `windows-engine`. Elle présente la préférence enregistrée et permet de choisir un moteur dans la liste autorisée. Chaque enregistrement exige une lecture, un motif et une confirmation. Après une tentative, une nouvelle lecture réarme la commande. La vue signale aussi un frontal manquant ou une préférence dynamique désactivée.

Le service relit la préférence à l’intervalle de ses sondes. Une préférence absente, invalide ou devenue trop ancienne en mémoire ferme les nouvelles admissions. Une préférence valide ordonne les moteurs qui satisfont les contrôles d’éligibilité et de fraîcheur. Le repli utilise un autre moteur éligible en cas d’indisponibilité du préféré. Une connexion déjà établie continue sur le moteur qu’elle a rejoint.

La préférence est locale à l’enregistrement du frontal. Le fichier est distinct pour chaque digest de configuration, et les journaux d’opération conservent l’acteur et le motif. L’API de préférence confirme l’enregistrement. L’API runtime lit séparément l’état du frontal.

### Observation du frontal en fonctionnement

`GET /api/v1/engine-setup/ingress/relay/runtime` demande un instantané au service Windows détenu par cette console. Le serveur vérifie l’enregistrement et la commande SCM, le PID du service et le chemin de son image. Il vérifie l’identité du serveur de pipe avant d’envoyer la demande de lecture. Le verrouillage de l’accès au canal local repose sur les droits de LocalSystem et des Administrateurs Windows. Après la lecture, le serveur revérifie l’enregistrement et le processus. Une observation de plus de cinq secondes est refusée.

La réponse donne le périmètre commun à l’API de préférence, le digest de configuration, l’heure de la capture, l’état de l’écoute, la préférence lue et, en mode dynamique, sa révision. Chaque moteur présente l’éligibilité issue de la dernière observation, l’âge de cette observation et le nombre de flux TCP effectivement relayés. `selectionReady` indique que les conditions de sélection sont réunies. La capacité de connexions peut être saturée. Les sessions VPN admises se lisent séparément auprès du moteur.

Un frontal en veille VIP sans relais actif, un service absent ou une réponse invérifiable donne `503` sans compteurs. Les API de préférence et d’observation réalisent des lectures distinctes. Leurs périmètres et leurs révisions permettent de rapprocher une décision enregistrée de son observation.

La vue **État du frontal** apparaît dans les consoles Web et Windows lorsque la session administrateur annonce `ingressRuntimeObservationEnabled`. Une actualisation relève l’écoute TCP, la préférence observée et les flux par moteur. La vue lit séparément la préférence enregistrée quand la session le permet. Elle compare les deux préférences si le périmètre et l’ordre des moteurs concordent et que les deux révisions dynamiques sont renseignées. Si le frontal répond `503`, la vue retire les mesures du frontal et peut encore présenter la préférence lue séparément.

La recette du 25 novembre a démarré l’hôte du frontal sous LocalSystem par SCM dans le client Windows Speed8. Le lecteur du produit a confirmé le PID de ce service, la préférence dynamique de révision 1 et trois relevés d’activité `0 → 1 → 0` autour d’un échange TCP de vingt octets. La source HMAC et le backend d’écho étaient des fixtures en boucle locale. Le service et la tâche de recette ont été supprimés après l’essai. Le MSI, l’enregistrement administratif et les scénarios inter-nœuds restent à qualifier. [Rapport SCM](evidence/ingress-runtime-scm-20261125/report.json)

## Drainage du moteur commercial

L’API administrateur `GET /api/v1/engine-setup/admission-maintenance` lit l’état du moteur SCM détenu par la console du nœud. Elle renvoie le mode `open` ou `draining`, sa révision et les compteurs observés des sessions actives et des admissions en attente de confirmation. Les négociations qui n’ont encore réservé aucune session peuvent être en cours. En mode `draining`, elles ne peuvent pas acquérir de session. Une réponse indisponible empêche de conclure au drainage.

Le `PUT` sur la même route attend `baseRevision`, `admission` et une clé UUID `key`, avec le motif d’audit dans `X-Change-Reason`. Le moteur enregistre le changement de mode dans son journal durable avant de l’appliquer. Une répétition exacte du dernier changement renvoie l’état courant sans ajouter une autre révision. Une ancienne révision ou une clé utilisée pour une autre demande est refusée. La console journalise l’acteur, le motif et l’issue qu’elle a pu vérifier.

Les consoles Web et Windows exposent la maintenance des admissions aux sessions administrateur qui annoncent `engineAdmissionMaintenanceEnabled`, dans les modes `configuration-history` et `windows-engine`. Elles exigent une lecture de l’état, un motif et une confirmation pour chaque changement. Le champ `scope` de la réponse lie la revue à l’enregistrement du moteur et à sa configuration. Les consoles le renvoient dans `expectedScope`. Si l’enregistrement change avant la commande, le serveur répond `409` avant de transmettre la demande au moteur. Un résultat incertain exige une nouvelle lecture avant toute autre commande. Les compteurs décrivent l’activité du moteur au moment de la lecture.

En maintenance, le moteur refuse les nouvelles admissions KVP4 et KVP5, y compris celles qui arrivent directement au moteur. Un permis réservé avant le changement de révision ne peut plus être confirmé. Les sessions établies conservent leurs règles de sécurité et se terminent normalement. Le relais cesse de sélectionner le moteur lorsque son observation d’admission est retirée ou expire. La remise en service est explicite et les contrôles de fraîcheur continuent de s’appliquer.

Le drainage ne lance aucune opération SCM ou MSI. Après le premier changement journalisé, un ancien moteur qui ignore l’action `admission.change` refuse ce journal au démarrage. La compatibilité N/N+1 et la restauration d’une version antérieure restent à qualifier avant une mise à jour successive.

### Précontrôle du journal avant changement de paquet

Lorsque la maintenance hors ligne réassocie le service à un paquet installé et vérifié, le moteur doit être arrêté. Le contrôle de syntaxe et de politique du candidat est suivi de `kvp-server-production --verify-administration-journal <configuration-candidate>`. Le candidat rejoue le journal existant avec le parseur du démarrage. Son résultat contient le SHA-256 des octets lus, l’organisation, le nombre d’enregistrements, la révision et le mode d’admission.

La maintenance exige que les deux configurations désignent exactement le même journal et la même organisation. Elle consulte le fichier sous un verrou de lecture qui interdit sa modification ou son remplacement jusqu’à la fin de la réassociation. Le SHA-256 vérifié figure dans le journal d’intention de la maintenance. Un binaire sans cette commande, un résultat incohérent ou un journal illisible arrête l’opération avant la préparation du remplacement des liaisons actives.

Ce contrôle s’applique à la réassociation hors ligne. La qualification du retour arrière MSI et celle des autres magasins de sécurité restent ouvertes.

## Écritures de la configuration produit

La présence explicite de `configuration-ha.json` dans le répertoire protégé de la console active le périmètre `configuration-history`. Le document `kermaria-configuration-ha-v1` contient la topologie, les adresses et ports dédiés des pairs, le nom DNS du pair, les empreintes de certificats côté local et distant, la concurrence et le délai de sonde. Les certificats locaux sont sélectionnés dans `LocalMachine/My`. Les identités de certificat des deux nœuds doivent être distinctes.

La console HA expose la configuration produit et la gestion du rôle. Avec cette configuration, le démarrage exige un répertoire Windows protégé à propriétaire machine et un mode HA Windows historique désenrôlé. L'inscription est explicite. Le journal sous `configuration-ha-authority` maintient l'enrôlement au redémarrage en cas de perte du JSON. Pour un processus qui a déjà observé l'enrôlement, l'obligation de permis reste active pendant toute sa durée de vie. Le mode autonome ordinaire est disponible sur un répertoire autonome.

Sur un stockage valide, le GET de l’autorité Configuration renvoie `200` avec `journalInitialized: false` et `localPermit: false` tant que le journal du rôle est absent. Cette lecture laisse le stockage vierge. Un chemin invalide, un propriétaire machine non vérifié ou un journal illisible laisse l’état d’autorité indisponible.

| Route administrative | Effet |
| --- | --- |
| `GET /api/v1/ha/configuration` | État local du journal, de l'écoute de preuves, du permis, de l'option de transfert des mutations et du dernier cycle de réplication périodique. |
| `POST /api/v1/ha/configuration/initialize` | Crée explicitement le journal du rôle Configuration. |
| `POST /api/v1/ha/configuration/acquire` | Obtient une preuve mTLS du pair portant sur le même historique complet et publie le permis local. |
| `POST /api/v1/ha/configuration/release` | Vérifie auprès du pair que son historique correspond, puis revérifie le digest sous verrou au moment de consommer le permis. |
| `POST /api/v1/ha/configuration/finish-release/{operation}` | Achève ou relit une cession durable avec l'identifiant exact. |
| `POST /api/v1/ha/configuration/catch-up` | Le suiveur récupère l'historique du titulaire désigné. Le résultat expose la révision, le SHA‑256 persisté et le fait qu'une écriture a eu lieu. |
| `POST /api/v1/ha/configuration/confirm-replica` | Le titulaire demande une preuve de correspondance au pair pour une époque, une révision et un SHA‑256 précis, puis vérifie à nouveau sa propre tête. |

Les mutations exigent une session administrative et le motif `X-Change-Reason`. Les routes PUT et rollback de la configuration produit passent par le même magasin et le même permis que les appels directs au magasin. Le permis est vérifié dans la portée du répertoire d'autorité de ce magasin. Un historique en cours de transaction rend la preuve indisponible. Le transfert échoue si un historique divergent ou une écriture intervenue après la revue invalide la correspondance. L'ancienne copie reste intacte et le rôle vivant conserve son permis lorsque la revue de cession est devenue obsolète.

Dans la console Web, la page **Haute disponibilité** affiche l'autorité de configuration lorsque la session administrateur annonce `configuration-history`. La page affiche la révision locale, le journal, l'écoute locale du canal de preuve, le titulaire désigné, l'époque, le permis, les options de réplication et le dernier cycle observé. Elle propose les opérations adaptées à ces données. La finalisation utilise l'identifiant de cession lu dans le journal. La migration soumet la revue validée pour le cluster, les nœuds, la génération et l'époque courants. Le serveur conserve la décision finale sur les preuves et les révisions. Une indisponibilité masque les commandes du mode courant. Le mode historique de bascule du moteur reste disponible lorsqu'il est annoncé par la session.

La console Windows **Kermaria VPN Server** utilise le même contrat `configuration-history`. Le MSI référence le raccourci du menu Démarrer vers `admin/Kermaria.Server.Admin.exe`. Cette application est distincte de l'assistant initial élevé. Elle demande l'adresse de gestion, puis ouvre une session API avec le mot de passe administrateur ou le jeton historique. Elle utilise la confiance HTTPS de Windows et accepte HTTP seulement sur `127.0.0.1` avec un port explicite. Les identifiants de session restent en mémoire et les requêtes suivent l'autorité saisie. Le lancement prend éventuellement une adresse comme premier argument et `--en` pour l'anglais. L'ouverture de la console laisse la mise en service du moteur sous contrôle de l'administrateur.

### Mutations adressées au suiveur

Après avoir installé des binaires compatibles sur les deux nœuds, l'administrateur peut définir `forwardPeerMutations` à `true` dans leurs fichiers `configuration-ha.json`. L'option est désactivée par défaut. Elle couvre `PUT /api/v1/configuration` et `POST /api/v1/configuration/rollback/{revision}`. La console qui reçoit la requête vérifie l'authentification et l'autorisation de l'administrateur. Le nœud titulaire autorise le pair mTLS configuré à transmettre l'identité de l'administrateur, son motif et la révision `If-Match`. La requête lie le cluster, les nœuds, la génération, l'époque et un nonce frais. Seul le titulaire du permis exact valide la mutation. Le canal utilise le marqueur `KHAMUT1!`, une enveloppe limitée à 2 Mio et un corps de configuration limité à 1 Mio. Les trames de lecture de la preuve restent limitées à 4 Kio.

### Coordination du heartbeat et reprise locale

Le bloc facultatif `coordination` de `configuration-ha.json` se charge au démarrage du service. Son absence conserve les opérations coopératives manuelles et désactive les sondes périodiques. Les nœuds qui utilisent le bloc émettent un défi par le canal de preuve mTLS. La réponse doit correspondre au cluster, à la génération, aux deux nœuds et au nonce. L’âge de la dernière observation est mesuré avec une horloge monotone. Le service expose séparément son écoute locale, la réponse du pair et le permis de chaque rôle dans `GET /api/v1/ha/coordination`.

| Profil | Comportement de reprise disponible |
| --- | --- |
| `STRICT` | Reprise manuelle avec preuve d’exclusion fraîche. |
| `ADAPTIVE` | Avec `autoResumeLocalAuthorities: true`, le coordinateur peut demander la réautorisation d’un rôle dont le journal local indique déjà `Held`. Le seuil de succès doit être atteint. En cas d’incertitude, le suiveur attend. |
| `AVAILABILITY_FIRST` | L’administrateur doit définir `acceptAvailabilityTradeoff: true`. Avec l’option de reprise automatique, la VIP déjà détenue durablement peut tenter la réautorisation au premier heartbeat authentifié frais. L’écriture suit le seuil normal. Chaque réautorisation reste soumise à la preuve d’exclusion du rôle. |

Les profils `ADAPTIVE` et `AVAILABILITY_FIRST` exigent un `preferredNode` qui correspond exactement à l’un des deux nœuds. La préférence explique l’abstention en cas d’incertitude. Le registre conserve l’état durable et l’éligibilité de chaque rôle. Un heartbeat frais permet de planifier une tentative. Le permis exige ensuite la preuve d’exclusion indépendante et la relecture du même état durable sous verrou. Une reprise automatique conserve l’époque. Un journal initial, une cession en attente et un rôle détenu par le pair restent hors du périmètre de cette automatisation.

Exemple d’un bloc explicite pour un banc à deux nœuds.

```json
{
  "profile": "ADAPTIVE",
  "preferredNode": "node-a",
  "heartbeatIntervalMs": 1000,
  "heartbeatTimeoutMs": 750,
  "failureThreshold": 3,
  "recoveryThreshold": 2,
  "evidenceMaxAgeMs": 5000,
  "autoResumeLocalAuthorities": true
}
```

Les décisions d’observation qui changent et les tentatives automatiques sont journalisées dans le stockage protégé de gestion. Une tentative exige l’enregistrement préalable de sa décision. Un résultat en attente suspend les nouvelles reprises automatiques jusqu’à son enregistrement. Après un redémarrage, une décision préparée dont le résultat manque ou est illisible est clôturée avec l’état `interrupted-unknown`. Les refus répétés rallongent le délai de 5 s jusqu’à 15 min par rôle. Le modèle actuel utilise le canal de preuve du pair et son journal local. La combinaison de sources externes, l’élection après exclusion externe et la qualification sur hôtes distincts restent des travaux ouverts.

Sur Speed8, le service de gestion redémarré sous SCM a exposé `indeterminate` tant que le canal était inaccessible, avec les deux permis absents. Après le retour des réponses mTLS, il a retrouvé automatiquement les deux permis à l’époque 1. Le runner a rapproché les deux audits préparés et finalisés des permis vivants et du trafic d’écho sur la VIP. [Rapport SCM ADAPTIVE](evidence/ha-adaptive-scm-20261125/report.json)

Dans les consoles Web et Windows, la vue Configuration affiche le profil, le signal authentifié du pair, son âge à la lecture, les permis, les motifs, l’audit et la dernière tentative automatique. L’actualisation lit l’autorité et la coordination en parallèle. Le journal reste lisible si la réponse de coordination échoue. Les consoles écartent les observations contradictoires et celles d’un autre périmètre. La console Windows borne sa lecture facultative à huit secondes. La recette visuelle a utilisé un rejeu local des observations Speed8 dans le navigateur intégré et la fenêtre WPF native. [Rapport des consoles](evidence/ha-coordination-console-20261125/report.json)

#### Avis Zabbix

Le bloc facultatif `zabbix` dans `configuration-ha.json` accompagne un bloc `coordination` explicite. L’administrateur renseigne `apiUrl` en HTTPS, `certificateSha256` et le `triggerId` sélectionné. Le jeton API de lecture est fourni dans `configuration-ha-zabbix.token` sous la racine de données protégée. Le client interroge ce déclencheur par `trigger.get`, avec un identifiant propre à la requête et une réponse bornée. Le certificat doit satisfaire la confiance système, la révocation et l’empreinte configurée. [Référence de l’API Zabbix](https://www.zabbix.com/documentation/current/en/manual/api) · [Référence de trigger.get](https://www.zabbix.com/documentation/current/en/manual/api/reference/trigger/get)

Les paramètres `pollIntervalMs`, `timeoutMs` et `maxAgeMs` valent respectivement 5 000, 1 500 et 20 000 ms par défaut. L’âge correspond à la dernière réponse API acceptée par le service. Une lecture échouée retire l’échantillon précédent. L’API de coordination présente l’état de supervision et l’état du heartbeat séparément. Les consoles présentent l’avis avec sa fraîcheur et l’évaluation des deux signaux. Les décisions d’autorité et leur journal continuent à utiliser les preuves d’exclusion du pair. Le journal joint l’avis disponible aux décisions et tentatives de réautorisation.

Dans la recette Speed8, l’API a publié `unavailable` pour une source configurée sans jeton. Les deux services Windows ont continué à refuser les acquisitions pendant la coupure et le titulaire a repris ses deux permis après le retour du mTLS. Les tests locaux couvrent séparément la requête et les réponses JSON-RPC ainsi que le rejet d’un certificat auto-signé non approuvé. La lecture nominale contre une instance Zabbix reste à qualifier. [Rapport supervision](evidence/ha-zabbix-supervision-20261125/report.json)

Le client peut fournir un `Idempotency-Key` au format UUID canonique. La console Web réemploie cette clé pendant la session pour une nouvelle tentative sur le même brouillon, avec la même révision de base et le même motif. Le serveur renvoie la clé utilisée. La révision, l'identifiant et l'empreinte du changement sont publiés atomiquement dans le même historique. La répétition d'une demande identique renvoie sa révision historique et `X-Configuration-Operation-Applied: false`. Réutiliser une clé pour une demande différente retourne un conflit. Après un HTTP 503 `configuration_forwarding_unconfirmed`, la même clé permet de retrouver l'issue d'une demande dont l'accusé s'est perdu.

Une réponse HTTP réussie avec `X-Configuration-Durability: leader-local` confirme la persistance sur le titulaire. Le rattrapage du suiveur et la confirmation explicite du réplica établissent la convergence. Une mutation dont le titulaire disparaît avant le rattrapage peut être perdue. Les anciennes versions du lecteur strict ne comprennent pas la métadonnée d'opération. Les historiques sans cette métadonnée conservent leur encodage. Dès la première mutation qui l'enregistre, l'historique requiert un lecteur compatible. L'export vers un ancien format refuse de retirer ces reçus.

### Comptes et groupes locaux de hub

L'option `replicateLocalHubAccounts` est désactivée par défaut. Après mise à jour des deux binaires, l'administrateur l'active sur les deux nœuds pour répliquer ces données. Les routes `/api/v1/local-hub-accounts/{org}/{hub}` sont alors disponibles. La lecture reflète le dernier état local. Le PUT exige un administrateur authentifié, la révision des comptes dans `If-Match`, un motif et le permis d'écriture du nœud qui reçoit la requête. Les mutations de comptes sont saisies sur le titulaire. La réponse `leader-local` confirme la persistance sur ce nœud. Le transfert des mutations produit reste indépendant.

La publication fait avancer la révision de la configuration et celle des comptes dans une seule écriture atomique. Elle conserve l'état courant des groupes, des droits, des identifiants, des sels et des vérificateurs. Le journal conserve l'acteur, le motif, la révision et le digest de chaque publication. Les mots de passe et les anciens vérificateurs sont absents de l'historique courant. Le rollback produit conserve les droits en vigueur et refuse de retirer un hub encore référencé. La présence du fichier de comptes autonome `local-hub-accounts.json` bloque les opérations HA ordinaires jusqu'à la migration explicite. Les anciens lecteurs requièrent un historique antérieur à l'introduction du format répliqué des comptes.

Le pair mTLS doit demander explicitement ces données avec le protocole v2 et le titulaire doit autoriser leur export. Quand l'image contient des comptes, les demandes ordinaires et la version v1 sont refusées. La réception revérifie l'autorisation, la portée et le digest avant publication sous ACL protégées. La copie de rattrapage fait partie de l'historique vérifié avant cession.

Le courtier local requiert un permis vivant pour toute nouvelle authentification avec un compte répliqué. Il vérifie de nouveau l'état du compte et le permis après le calcul du mot de passe. Tant qu'un nœud reste suiveur, le courtier refuse ces authentifications. Après promotion il conserve les identifiants des comptes. Le moteur requiert toujours sa politique signée et sa propre validation des droits applicables. Les paramètres annuaire, le provisionnement sur deux nœuds et l'éligibilité des moteurs suiveurs restent à qualifier ou à intégrer.

#### Migration depuis le magasin autonome

La migration concerne le titulaire désigné qui détient l'unique fichier actif `local-hub-accounts.json`. Les deux journaux Configuration doivent être initialisés, les historiques produit doivent correspondre et `replicateLocalHubAccounts` doit être activé sur les deux nœuds. Le pair doit disposer d'un historique compatible avec le périmètre HA et d'un magasin sans fichier actif de comptes autonomes. Les accès locaux sont suspendus pendant cette transition. Mettre à niveau les lecteurs des deux nœuds avant l'import, car une révision importée conserve la numérotation autonome et porte une métadonnée de migration.

1. Sur le titulaire désigné, lire `GET /api/v1/ha/configuration/local-accounts-migration` en tant qu'administrateur. La réponse contient le cluster, la génération, l'époque, les nœuds, les révisions et les empreintes de l'historique et des comptes. Elle ne contient aucun identifiant de compte ni vérificateur.
2. Envoyer cette réponse telle quelle à `POST /api/v1/ha/configuration/local-accounts-migration` avec `Content-Type: application/json` et un `X-Change-Reason`. Le titulaire obtient une preuve fraîche du pair par mTLS. Il publie une nouvelle révision produit sous permis, reprend la révision autonome des comptes et conserve leurs droits, leurs identifiants, leurs sels et leurs vérificateurs. L'opération archive ensuite la source locale sous `local-hub-accounts-pre-ha.json` dans le même répertoire protégé, sans écraser un fichier existant. Le permis utilisé pour l'import est libéré à la fin de l'opération.
3. Si la publication a réussi et que le renommage a échoué, vérifier le fichier source et les verrous de partage du stockage protégé. Relire la revue avec le GET et la soumettre à nouveau. Le titulaire durable peut terminer ou confirmer l'archivage à froid pour la même revue publiée. La réponse renvoie `alreadyCommitted: true` et la révision importée. Tant que le fichier actif est présent, la réplication et les autres opérations protégées refusent cet état.
4. Sur le suiveur, déclencher le rattrapage avec `/api/v1/ha/configuration/catch-up`, ou attendre le cycle périodique déjà activé. Sur le titulaire, réacquérir le permis par `/api/v1/ha/configuration/acquire` après convergence. L'archive contient encore les vérificateurs d'origine. Elle doit rester dans le stockage protégé selon la politique de conservation. Le rollback produit ne réinstalle pas les comptes autonomes.

#### Autorisation des sessions en cours

Le moteur commercial réévalue les sessions des comptes locaux auprès du courtier authentifié, par lot d'au plus 256 contrôles. Chaque contrôle porte sur l'organisation, le hub, l'identifiant de compte et la couche déjà admise. Le courtier relit le jeton local protégé et les droits courants. En HA, il vérifie le permis vivant du magasin au moment du contrôle. Ce contrôle s'ajoute à la politique signée du moteur. Le canal de renouvellement transporte les identifiants et les décisions d'accès. Le mot de passe sert uniquement à l'authentification initiale.

Un refus explicite ferme la génération contrôlée, retire sa session et purge les entrées MAC apprises sur son port. Une réponse tardive peut renouveler uniquement la génération encore active et encore valide. Lorsque le courtier reste indisponible, la session cesse d'être admissible à l'échéance du dernier contrôle réussi. L'échéance court depuis l'envoi de la demande au courtier. Elle bloque les entrées, les sorties du tunnel et les trames destinées au pont qui attendent encore leur injection. Le moteur journalise l'indisponibilité, le rétablissement, le refus ou l'expiration. Les connexions Active Directory et mTLS continuent d'appliquer leurs propres contrôles.

Le champ commercial signé `local_account_freshness` associe `hub_id` et `max_stale_seconds`. Il borne chaque droit local de **1 à 10 secondes**. Un hub sans entrée conserve **10 secondes**. Le moteur interroge normalement le courtier chaque seconde et raccourcit cet intervalle jusqu'au tiers de la durée signée la plus courte. Les limites s'appliquent séparément à chaque hub au sein d'un même lot. Une échéance courte peut suspendre la session si le courtier ne répond pas à temps.

Dans la console de politiques signées, l'action « Modifier le délai maximal des droits locaux » affiche l'ancienne et la nouvelle valeur dans la revue `ADVANCE`. Le renouvellement et la reprise après expiration conservent les limites existantes. Le champ s'inscrit dans la politique de l'organisation et peut préparer le délai d'un hub avant l'ajout d'une liaison. Il ne crée aucun hub et n'accorde aucun accès. Les lecteurs stricts des versions précédentes rejettent une politique contenant le champ. Mettre à niveau le service de gestion puis le moteur sur les nœuds concernés avant la première publication qui le contient. Les garanties sur un cluster partitionné restent à qualifier.

## Rattrapage de l'historique

Le rattrapage est disponible sur commande administrative. Le champ facultatif `replicationIntervalMs` dans `configuration-ha.json` permet de l'exécuter périodiquement, de 250 à 60 000 ms. Un champ absent ou `null` laisse la commande manuelle disponible. Le cycle périodique démarre après l'écoute mTLS. Il traite uniquement un suiveur dont le journal désigne le pair comme titulaire et partage le verrou des transitions administratives. L'API expose le résultat du dernier cycle. La date et la révision apparaissent lorsqu'un cycle a appliqué ou confirmé l'historique local.

Le 25 novembre, les services de gestion du produit ont exercé le rôle Configuration sous SCM dans les deux invités Windows Speed8. Avec une période de 1,5 s, B a répliqué la révision 1 et A a confirmé le réplica avant la cession. Après acquisition à l’époque 2, B a publié la révision 2 pendant l’arrêt de A, dont le processus et les ports avaient disparu. A a redémarré avec une nouvelle identité de processus et a rattrapé la révision 2 en restant suiveur. L’API a refusé une écriture sur A sans permis et une révision périmée sur B. Les SHA-256 confirmés correspondent aux octets des deux historiques, y compris après l’arrêt. L’essai couvre une cession coopérative suivie de l’arrêt d’un service. La perte inopinée d’un hyperviseur et la qualification du paquet signé restent ouvertes. [Rapport SCM Configuration](evidence/configuration-authority-scm-20261125/report.json)

Le titulaire vivant exporte l'image canonique de l'historique sous permis. À froid, le titulaire durable en phase `Held` peut servir cette image en lecture seule après contrôle exclusif du fichier de permis et de l'état exact du journal. Le suiveur peut ainsi récupérer les révisions en avance avant l'acquisition par le titulaire à la même époque. L'acquisition exige toujours une preuve fraîche du pair et la correspondance de l'historique complet.

Le canal mTLS lie la demande à l'identité du cluster, aux deux nœuds, à la génération, à l'époque et à un nonce aléatoire. Le suiveur vérifie cette correspondance avant tout accès en écriture. La demande `pull-history-v2` inclut le SHA‑256 local. Si le digest correspond, le titulaire renvoie la révision et le digest dans un en-tête sans corps. Si le pair ne fournit aucune réponse v2, le suiveur peut essayer `pull-history-v1` avec un nouveau nonce. Toute réponse reçue est vérifiée avant application. Les demandes de lecture, les preuves ordinaires et les en-têtes restent bornés à 4 Kio chacun. L'image est limitée à 16 Mio. Le transport borne la concurrence de l'écoute selon un budget de 64 Mio pour les trames de réponse et, avec le transfert activé, les trames de mutation entrantes.

Le suiveur vérifie à nouveau son rôle durable et le digest local sous verrou. L'historique local doit être un préfixe exact de l'image reçue. Une image identique conserve la révision et laisse le fichier en place. L'image étendue est validée puis publiée atomiquement, avec écriture forcée sur Windows, avant le retour de l'acquittement. Une confirmation côté titulaire décrit la tête vérifiée à cet instant.

Les données répliquées couvrent l'historique partagé de la configuration produit. Les révisions contenant des transports, des modules ou des fournisseurs PKI sont refusées en mode HA à cause des bindings locaux, chemins et paramètres opaques que ces collections peuvent porter. La séparation de ces paramètres en magasins locaux typés reste à intégrer. Le mode autonome conserve ses catégories de configuration.

La réplication des autres magasins métier et la qualification des mutations transmises, des comptes et du cycle périodique sur deux machines restent ouvertes.

## Limites de qualification et reprise

En mode coopératif, la perte du pair empêche une acquisition ou une reprise froide. Un ancien état local restauré échoue si l'autre nœud a conservé une époque plus récente. La protection contre la restauration simultanée d'anciens préfixes nécessite un point de contrôle monotone indépendant, ou un fencing externe vérifié. Une chaîne de hachage locale détecte les ruptures de journal et les transitions invalides, avec les protections de stockage comme frontière de confiance.

### Acquisition sur reçu d’exclusion externe

L’administrateur peut déclarer `externalExclusion` dans `configuration-ha.json`. Le bloc contient `apiUrl` en HTTPS, `serverCertificateSha256`, `clientCertificateSha256`, `signingKeySpki` en base64 et `timeoutMs` facultatif, réglé à 5 000 ms par défaut. L’extrémité et ses identités sont distinctes de celles du pair coopératif. Le certificat HTTPS de la source est distinct de celui de Zabbix et répond aux contrôles de confiance système, de révocation et d’épinglage. Le certificat client dédié provient de `LocalMachine/My`. La clé publique RSA du signataire indépendant est provisionnée par l’administrateur.

Les API administrateur `POST /api/v1/ha/configuration/acquire-after-exclusion` et `POST /api/v1/ha/ingress-vip/acquire-after-exclusion` exigent un rôle enrôlé, l’écoute locale et un motif `X-Change-Reason`. Le client consulte le service d’exclusion à propos d’un embargo déjà effectif et maintenu. Celui-ci doit contrôler indépendamment le titulaire, l’époque et le transfert de référence et maintenir l’exclusion jusqu’à réconciliation. La restauration de la capacité de l’ancien nœud dépend de cette réconciliation. Un état d’alimentation ou une alerte de supervision appartient au diagnostic.

Le POST vers le service externe contient le cluster, la génération, le rôle, le candidat, le titulaire du journal local, le pair exclu, les deux époques, le transfert précédent, un nonce et une empreinte de ressource. Pour Configuration, l’empreinte correspond à l’historique local complet. L’autorité externe doit l’attester par rapport à l’historique durable de référence. Pour la VIP, l’empreinte identifie l’adresse et le préfixe. Le service retourne l’enveloppe JSON `payload` et `signature` en base64, signée RSA-PSS/SHA-256 sur les octets exacts du payload. Le payload `kermaria-ha-external-exclusion-v1` porte le défi complet, une opération distincte, le résultat `fenced-until-reconciled` et deux dates UTC. Le reçu a une durée de validité maximale de 60 secondes. Cette durée délimite la fenêtre de validation du reçu. L’embargo du pair demeure applicable jusqu’à réconciliation.

Le défi utilise les champs `clusterId`, `generation`, `role` (1 pour Configuration, 2 pour VIP), `candidate`, `previousHolder`, `excludedNode`, `previousEpoch`, `previousTransfer`, `epoch`, `nonce` et `resourceSha256`. Les champs du payload signé sont `schema`, `challenge`, `operationId`, `outcome`, `issuedAt` et `expiresAt`. Le nonce est hexadécimal majuscule et l’empreinte hexadécimale minuscule. Un fournisseur qui ne dispose pas d’un reçu pour le défi exact peut répondre `404` ou `409`.

Le service vérifie le reçu sous le verrou de permis, journalise la preuve exacte, puis relit l’état attendu et la validité avant l’écriture durable. Un suiveur promu avance d’une époque. Une réautorisation du titulaire déjà enregistré conserve l’époque et le transfert. Les contrôles habituels du magasin Configuration et de l’alias Windows restent en vigueur. Les résultats d’activation et leurs observations durables sont stockés séparément. La prochaine demande rapproche les audits interrompus avec un état `interrupted-unknown`.

Les GET de statut publient `externalExclusionConfigured`. Une acquisition refusée renvoie `409 external_exclusion_acquisition_refused` avec son identifiant et l’état durable observé si le journal est lisible. Après une activation réussie, `auditOutcomeRecorded` indique si l’issue a été enregistrée. Le reçu vérifié et sa signature sont archivés avec la clé publique et l’empreinte du signataire.

Les tests locaux vérifient les deux rôles avec de vraies signatures et un journal protégé de fixture. Speed8 vérifie les quatre refus avec l’identité TLS cliente du fournisseur volontairement absente, puis la reprise coopérative. L’acquisition externe positive sous SCM, le déploiement d’un émetteur d’exclusion indépendant et le retour du pair après réconciliation restent à qualifier. [Rapport exclusion](evidence/ha-external-exclusion-20261125/report.json)

Depuis la racine du dépôt, exécuter les deux suites avec un répertoire de fixture neuf pour la suite de journal.

```powershell
$fixture = Join-Path (Get-Location).Path (".tmp/external-exclusion-" + [guid]::NewGuid().ToString("N"))
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj -- --ha-external-exclusion $fixture
dotnet run --project server/control-api/Kermaria.Commercial.Tests/Tests.csproj -- --ha-external-exclusion
```

La recette locale du journal de configuration éprouve les fichiers et leur contention entre processus Windows, le retour coopératif de l'époque 1 à 2 puis 3, un redémarrage avec transfert en attente, des écritures réelles de fixture et le canal mTLS sur boucle locale. Le rattrapage vérifie l'application d'une image supérieure à 4 Kio, la direction inversée après cession, le rejet d'une réponse antérieure et les refus de divergence, de régression et d'autorité avancée. La même recette couvre le repli v1, la réponse v2 sans corps, le rattrapage auprès du titulaire à froid et son réarmement après preuve. Le test de la console vérifie séparément la validation de l'intervalle, la sérialisation des cycles du minuteur et son arrêt sur annulation. La recette physique avec la PKI de déploiement, deux hôtes et un paquet signé reste ouverte.

La boucle locale couvre aussi la transmission d'un PUT supérieur à 4 Kio, le refus sur un port sans transfert, le pin client, le refus d'une époque ancienne, la perte d'une réponse après commit, le rejeu d'un accusé, le rollback à une nouvelle révision et l'idempotence après promotion du réplica. La suite de magasin couvre la contention et la validité des reçus dans l'historique. La liaison de cette chaîne aux routes d'administration sur deux services Windows reste à qualifier.

Pour les comptes locaux, la boucle mTLS couvre le refus lorsqu'un seul nœud active le transfert, la réplication suivie d'une promotion et le refus d'une nouvelle authentification après désactivation du compte. La recette ciblée du courtier appelle son traitement de requête avec un jeton local protégé et des magasins de fixture. Elle couvre le refus du suiveur et la conservation de l'identifiant après promotion. Le canal nommé d'un moteur en service Windows et le trafic VPN restent à qualifier dans cette configuration.

La recette de migration mTLS vérifie le premier import, le refus d'une preuve de pair ou d'une époque incompatible, la conservation de la source quand Windows refuse son déplacement, puis la reprise avec la revue relue depuis le magasin. Elle couvre aussi le rattrapage et la vérification du mot de passe d'origine dans le mode autorisé. Les fichiers et comptes sont des fixtures Windows locales. L'administration sur deux services Windows reste à qualifier.

La recette de la console Web charge le build Vite dans le navigateur intégré et utilise une fixture HTTP de l'API. Elle couvre la page du titulaire à froid, la revue d'une migration déjà publiée, l'envoi exact de cette revue, la réception de l'accusé d'archivage, l'acquisition et l'affichage des opérations permises après acquisition. Elle couvre également une indisponibilité du mode `configuration-history` et l'ouverture de la page historique pour une session `windows-engine`. Les tests du client HTTP vérifient la validation des réponses et l'éligibilité aux opérations par phase.

La recette Windows native a ouvert l'exécutable publié et vérifié l'écran initial et le verrouillage des opérations avant session. Le manifeste intégré déclare `asInvoker`. Le client REST est éprouvé séparément contre une fixture HTTP locale. Ce test couvre les sessions par cookie et jeton, les redirections refusées, le JSON dupliqué refusé, le motif Unicode et la soumission exacte de la revue lors d'une reprise d'archivage. WiX compile un MSI de fixture avec le runtime publié et sa table `Shortcut` référence l'exécutable récolté. L'installation signée et les actions depuis l'interface native sur deux services Windows restent à qualifier.

La recette des autorisations renouvelées utilise le traitement du courtier sur un canal nommé isolé. Elle couvre plusieurs requêtes sur la même connexion, le refus du mélange des protocoles, la désactivation et le permis HA. Les tests Rust couvrent le cadrage côté moteur, la fermeture de la génération refusée, le rejet d'une réponse tardive et l'interdiction d'injecter une trame en attente après expiration de l'autorisation. Le couple moteur et courtier en services Windows reste à éprouver avec du trafic L2 et L3.

Le test moteur applique des échéances distinctes à deux hubs renouvelés dans le même lot. Les tests de politique vérifient la signature, la plage des valeurs, la conservation du champ lors des transitions et son intégrité lors d'une reprise après expiration. La recette d'interopérabilité compare les empreintes préparées par la CLI Rust à partir du modèle .NET. Les tests Web exercent la préparation de la revue avec les réponses de fixture.

```powershell
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-authority <répertoire-fixture-protégé>
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-configuration-store <répertoire-fixture-protégé>
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-replication <répertoire-fixture-protégé>
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj --configuration Release -- --ha-role-evidence <répertoire-fixture-protégé>
dotnet run --project server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj --configuration Release -- --ha-account-broker <répertoire-fixture-protégé>
dotnet run --project server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj --configuration Release -- --renewed-authorization <répertoire-fixture-protégé>
cargo test -p kvp-policy --tests --release --locked --offline
cargo test -p kvp-server --lib --bin kvp-commercial-authority --release --locked --offline
cargo build -p kvp-server --bin kvp-server-production --bin kvp-commercial-authority --release --locked --offline
dotnet run --project server/control-api/CommercialPolicyInterop.Tests/CommercialPolicyInterop.Tests.csproj --configuration Release -- <kvp-commercial-authority.exe> <répertoire-fixture-neuf>
dotnet run --project server/production-edition/Admin.Tests/Admin.Tests.csproj --configuration Release
dotnet publish server/production-edition/Admin/Admin.csproj --configuration Release --runtime win-x64 --self-contained true
dotnet run --project server/control-api/Kermaria.Commercial.Tests/Tests.csproj --configuration Release -- --observe-ingress-vip-fixture
dotnet run --project server/production-edition/IngressVipAdmission.Tests/IngressVipAdmission.Tests.csproj --configuration Release -- <répertoire-fixture-neuf>
dotnet publish lab/ingress-vip-native/IngressVipNativeLab.csproj --configuration Release --runtime win-x64 --self-contained true
```
