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

Le transport d'évidence est dédié à la lecture. Il utilise TLS 1.3 mutuel et l'ALPN `kermaria-ha-role-evidence/1`, avec nom serveur, pin serveur, pin du client pair, chaîne et révocation vérifiés. Le marqueur `KHAPRF1!` précède un défi JSON cadré par quatre octets de longueur en ordre réseau, limité à 4 096 octets. La réponse cadrée contient une preuve ou une longueur nulle en cas d'indisponibilité. Le raccordement typé dans le host remet la preuve au registre après transport, puis le registre vérifie la correspondance exacte avec son propre défi.

## Écritures de la configuration produit

La présence explicite de `configuration-ha.json` dans le répertoire protégé de la console active le périmètre `configuration-history`. Le document `kermaria-configuration-ha-v1` contient la topologie, les adresses et ports dédiés des pairs, le nom DNS du pair, les empreintes de certificats côté local et distant, la concurrence et le délai de sonde. Les certificats locaux sont sélectionnés dans `LocalMachine/My`. Les identités de certificat des deux nœuds doivent être distinctes.

La console HA expose la configuration produit et la gestion du rôle. Avec cette configuration, le démarrage exige un répertoire Windows protégé à propriétaire machine et un mode HA Windows historique désenrôlé. L'inscription est explicite. Le journal sous `configuration-ha-authority` maintient l'enrôlement au redémarrage en cas de perte du JSON. Pour un processus qui a déjà observé l'enrôlement, l'obligation de permis reste active pendant toute sa durée de vie. Le mode autonome ordinaire est disponible sur un répertoire autonome.

| Route administrative | Effet |
| --- | --- |
| `GET /api/v1/ha/configuration` | État local du journal, de l'écoute de preuves, du permis et du dernier cycle de réplication périodique. |
| `POST /api/v1/ha/configuration/initialize` | Crée explicitement le journal du rôle Configuration. |
| `POST /api/v1/ha/configuration/acquire` | Obtient une preuve mTLS du pair portant sur le même historique complet et publie le permis local. |
| `POST /api/v1/ha/configuration/release` | Vérifie auprès du pair que son historique correspond, puis revérifie le digest sous verrou au moment de consommer le permis. |
| `POST /api/v1/ha/configuration/finish-release/{operation}` | Achève ou relit une cession durable avec l'identifiant exact. |
| `POST /api/v1/ha/configuration/catch-up` | Le suiveur récupère l'historique du titulaire désigné. Le résultat expose la révision, le SHA‑256 persisté et le fait qu'une écriture a eu lieu. |
| `POST /api/v1/ha/configuration/confirm-replica` | Le titulaire demande une preuve de correspondance au pair pour une époque, une révision et un SHA‑256 précis, puis vérifie à nouveau sa propre tête. |

Les mutations exigent une session administrative et le motif `X-Change-Reason`. Les routes PUT et rollback de la configuration produit passent par le même magasin et le même permis que les appels directs au magasin. Le permis est vérifié dans la portée du répertoire d'autorité de ce magasin. Un historique en cours de transaction rend la preuve indisponible. Le transfert échoue si un historique divergent ou une écriture intervenue après la revue invalide la correspondance. L'ancienne copie reste intacte et le rôle vivant conserve son permis lorsque la revue de cession est devenue obsolète.

## Rattrapage de l'historique

Le rattrapage est disponible sur commande administrative. Le champ facultatif `replicationIntervalMs` dans `configuration-ha.json` permet de l'exécuter périodiquement, de 250 à 60 000 ms. Un champ absent ou `null` laisse la commande manuelle disponible. Le cycle périodique démarre après l'écoute mTLS. Il traite uniquement un suiveur dont le journal désigne le pair comme titulaire et partage le verrou des transitions administratives. L'API expose le résultat du dernier cycle. La date et la révision apparaissent lorsqu'un cycle a appliqué ou confirmé l'historique local.

Le titulaire vivant exporte l'image canonique de l'historique sous permis. À froid, le titulaire durable en phase `Held` peut servir cette image en lecture seule après contrôle exclusif du fichier de permis et de l'état exact du journal. Le suiveur peut ainsi récupérer les révisions en avance avant l'acquisition par le titulaire à la même époque. L'acquisition exige toujours une preuve fraîche du pair et la correspondance de l'historique complet.

Le canal mTLS lie la demande à l'identité du cluster, aux deux nœuds, à la génération, à l'époque et à un nonce aléatoire. Le suiveur vérifie cette correspondance avant tout accès en écriture. La demande `pull-history-v2` inclut le SHA‑256 local. Si le digest correspond, le titulaire renvoie la révision et le digest dans un en-tête sans corps. Si le pair ne fournit aucune réponse v2, le suiveur peut essayer `pull-history-v1` avec un nouveau nonce. Toute réponse reçue est vérifiée avant application. Les demandes, les preuves ordinaires et les en-têtes restent bornés à 4 Kio chacun. L'image est limitée à 16 Mio. Le transport borne la concurrence du listener selon un budget de 64 Mio pour les corps de réponse.

Le suiveur vérifie à nouveau son rôle durable et le digest local sous verrou. L'historique local doit être un préfixe exact de l'image reçue. Une image identique conserve la révision et laisse le fichier en place. L'image étendue est validée puis publiée atomiquement, avec écriture forcée sur Windows, avant le retour de l'acquittement. Une confirmation côté titulaire décrit la tête vérifiée à cet instant.

Les données répliquées couvrent l'historique partagé de la configuration produit. Les révisions contenant des transports, des modules ou des fournisseurs PKI sont refusées en mode HA à cause des bindings locaux, chemins et paramètres opaques que ces collections peuvent porter. La séparation de ces paramètres en magasins locaux typés reste à intégrer. Le mode autonome conserve ses catégories de configuration.

L'acheminement des mutations depuis le suiveur, la réplication des autres magasins métier et la qualification du cycle périodique sur deux machines restent ouverts.

## Limites de qualification et reprise

La perte du pair empêche une acquisition ou une reprise froide. Un ancien état local restauré échoue si l'autre nœud a conservé une époque plus récente. La protection contre la restauration simultanée d'anciens préfixes nécessite un point de contrôle monotone indépendant, ou un fencing externe vérifié. Une chaîne de hachage locale détecte les ruptures de journal et les transitions invalides, avec les protections de stockage comme frontière de confiance.

La recette éprouve les fichiers et leur contention entre processus Windows, le retour coopératif de l'époque 1 à 2 puis 3, un redémarrage avec transfert en attente, des écritures réelles de fixture et le canal mTLS sur boucle locale. Le rattrapage vérifie l'application d'une image supérieure à 4 Kio, la direction inversée après cession, le rejet d'une réponse antérieure et les refus de divergence, de régression et d'autorité avancée. La même recette couvre le repli v1, la réponse v2 sans corps, le rattrapage auprès du titulaire à froid et son réarmement après preuve. Le test de la console vérifie séparément la validation de l'intervalle, la sérialisation des cycles du minuteur et son arrêt sur annulation. Le démarrage SCM avec la PKI de déploiement, le retrait de VIP avec preuve native et la qualification physique restent ouverts.

```powershell
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-authority <répertoire-fixture-protégé>
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-configuration-store <répertoire-fixture-protégé>
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-replication <répertoire-fixture-protégé>
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj --configuration Release -- --ha-role-evidence <répertoire-fixture-protégé>
```
