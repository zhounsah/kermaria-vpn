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
| `GET /api/v1/ha/configuration` | État local du journal, de l'écoute de preuves et du permis. |
| `POST /api/v1/ha/configuration/initialize` | Crée explicitement le journal du rôle Configuration. |
| `POST /api/v1/ha/configuration/acquire` | Obtient une preuve mTLS du pair portant sur le même historique complet et publie le permis local. |
| `POST /api/v1/ha/configuration/release` | Vérifie auprès du pair que son historique correspond, puis revérifie le digest sous verrou au moment de consommer le permis. |
| `POST /api/v1/ha/configuration/finish-release/{operation}` | Achève ou relit une cession durable avec l'identifiant exact. |

Les mutations exigent une session administrative et le motif `X-Change-Reason`. Les routes PUT et rollback de la configuration produit passent par le même magasin et le même permis que les appels directs au magasin. Le permis est vérifié dans la portée du répertoire d'autorité de ce magasin. Un historique en cours de transaction rend la preuve indisponible. Le transfert échoue si un historique divergent ou une écriture intervenue après la revue invalide la correspondance. L'ancienne copie reste intacte et le rôle vivant conserve son permis lorsque la revue de cession est devenue obsolète.

La réplication de l'historique et l'acheminement des mutations depuis le suiveur restent à intégrer. Le canal transporté ici établit la correspondance d'historique, et les données de réplication de la recette sont copiées explicitement entre fixtures. Les commandes visant les autres magasins métier, les modules déployés et les services réseau relèvent des lots de réplication et de bascule correspondants. Le périmètre actuel est protégé par un routage explicite de la console HA.

## Limites de qualification et reprise

La perte du pair empêche une acquisition ou une reprise froide. Un ancien état local restauré échoue si l'autre nœud a conservé une époque plus récente. La protection contre la restauration simultanée d'anciens préfixes nécessite un point de contrôle monotone indépendant, ou un fencing externe vérifié. Une chaîne de hachage locale détecte les ruptures de journal et les transitions invalides, avec les protections de stockage comme frontière de confiance.

La recette éprouve les fichiers et leur contention entre processus Windows, le retour coopératif de l'époque 1 à 2 puis 3, un redémarrage avec transfert en attente, des écritures réelles de fixture et le canal mTLS sur boucle locale. Le test de configuration vérifie aussi le sondeur sur un historique divergent, puis sur un historique identique après copie de fixture. Le démarrage SCM avec la PKI de déploiement, la réplication des autres magasins, le retrait de VIP avec preuve native et la qualification physique restent ouverts.

```powershell
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-authority <répertoire-fixture-protégé>
dotnet run --project shared/Kermaria.Configuration.Tests/Tests.csproj --configuration Release -- --ha-configuration-store <répertoire-fixture-protégé>
dotnet run --project server/tcp-ingress/TcpIngress.Tests/TcpIngress.Tests.csproj --configuration Release -- --ha-role-evidence <répertoire-fixture-protégé>
```
