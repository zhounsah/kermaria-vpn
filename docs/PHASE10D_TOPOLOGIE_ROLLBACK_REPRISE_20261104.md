# Phase 10D — proposition d'isolement et retour arrière, 4 novembre 2026

**Décision : conception proposée, G1 NO-GO en exécution.** Aucune VM ni aucun switch proposé n'existe à notre connaissance ; leurs VMId seront attribués lors de leur création et consignés avant démarrage. Aucun essai 10E n'est ouvert. La preuve IPC historique reste limitée à la sonde KVB1 ; admission QUIC et données Windows ne sont pas prouvées.

## Observations et comparaison

À 06:12:38 UTC, lecture seule Hyper-V réussie, code 0 : [données et chaînes complètes](../lab/evidence/phase10-realdata-trial/reprise-topologie-20261104/host-readonly.json). Sur SRV-01, A `d581af1b-7270-4374-a5db-fe4f71283374`, B `6ccfd791-95fb-407e-8836-0f16d4f20d7e`, QUAL `40900de7-8bf6-434e-8575-e626c52ecd14` et serveur `c31f4734-7a60-4851-8925-a4c70175a0e1` sont Running, Gen 2. Secure Boot : A et QUAL Off, B et serveur On. Les états invités, plus anciens, figurent dans [le relevé final](../lab/evidence/phase10-realdata-trial/final-20261104-readonly.md) : A est Scaffold, B sans pilote détecté, QUAL DATA_TRIAL historique déconnecté ; le serveur ne présente pas de listener aux anciens ports recherchés. Ces constats ne sont pas une preuve d'absence de tout autre service ni de l'état présent des invités.

Les trois switches observés sont Private : TEST `b1d46dbf-e293-474a-a455-07abfa885d3d` (A et serveur), B `f0e42b40-096d-4807-aa63-e3dc077f5a96` (B et serveur), QUAL `34a71977-6075-4bac-a93c-4946d1e8905c` (QUAL seule). L'inventaire des cartes retournées ne prouve pas à lui seul l'absence de routage ou de pont dans les invités. Les quatre disques actifs sont des AVHDX à parents : recopier un seul fichier actif serait incomplet. Chaînes, tailles et chemins exacts sont dans la preuve. Les checkpoints standard A/B/QUAL/serveur sont respectivement 4/1/2/1, antérieurs à l'état actuel ; ils ne sont pas des restaurations testées.

| Option | Bénéfice | Coût / décision |
| --- | --- | --- |
| Réaffecter A, B, QUAL et le serveur existants aux deux segments | Peu de nouvelles ressources | Modifie des références, A/B n'ont pas deux DATA_TRIAL équivalents, points anciens non restaurés sur copie. Écartée. |
| Trois VM neuves jetables, plus une VM de restauration jetable, avec deux switches Private dédiés | Préserve A/B/QUAL/serveur et évite la dépendance à leurs chaînes actives | Plus de RAM, stockage, licences et préparation ; retour sur copie à prouver. **Retenue sous réserve des gates et autorisations.** |

## Topologie cible LAB_ONLY

```text
Client C1 [nouvelle VMId à relever] -- Private P10D-R1 -- Relais [nouvelle VMId]
Client C2 [nouvelle VMId à relever] -- Private P10D-R2 -- Relais [même VMId]
Copie de restauration R [nouvelle VMId à relever] : déconnectée, hors campagne
```

| Objet | Carte Hyper-V prévue | IPv4 de transport proposée, statique | Autres attaches |
| --- | --- | --- | --- |
| `KVP-P10D-C1-DISPOSABLE` | `C1-underlay` → `vSwitch-KVP-P10D-R1` Private | `198.18.110.2/24` | aucune |
| `KVP-P10D-C2-DISPOSABLE` | `C2-underlay` → `vSwitch-KVP-P10D-R2` Private | `198.18.120.2/24` | aucune |
| `KVP-P10D-RELAY-DISPOSABLE` | `relay-C1` → R1 ; `relay-C2` → R2 | `198.18.110.1/24` ; `198.18.120.1/24` | aucune |
| `KVP-P10D-RESTORE-CHECK` | aucune carte connectée | aucune | aucune |

Les noms, IP et préfixes sont des **propositions non réservées**, à vérifier sans collision avant création ; chaque switch n'a que les deux ports indiqués, pas d'interface hôte et aucune connexion à un switch externe, NAT ou VLAN. Identifiants de switch, de cartes, MAC et VMId nouveaux : **inconnus**, à figer avec l'inventaire complet après création ; ne pas réutiliser ceux des originaux. Les VM ne sont pas jointes à HOME.BZH et ne possèdent aucun second adaptateur, interface de gestion réseau, VPN ou tunnel autre que Kermaria. Accès opérateur par console Hyper-V, sans routage vers les invités. Désactiver uniquement les mécanismes de connectivité ou configurations de labo après autorisation, sans désactiver les protections Windows.

Sur chaque invité : pas de passerelle, route par défaut, proxy, route vers production ni DNS de production ; vérifier routes IPv4/IPv6, interfaces cachées, NAT, ponts, services de routage et forwarding. Sur le relais, les deux interfaces restent distinctes, forwarding IPv4/IPv6, NAT, pont et Internet Connection Sharing absents ou inactifs ; autoriser sur pare-feu de chaque interface uniquement le trafic de contrôle nécessaire du client associé. Aucun pont réseau ou retransmission IP entre segments : seul le processus relais Kermaria autorisé traite les sessions QUIC. Deux réseaux Private ne suffisent pas à prouver cette propriété sans inspection et contrôle négatif.

Proposer UDP `4433` sur chacune des deux adresses du relais, sous réserve de compatibilité du binaire et de l'existence de deux endpoints d'écoute ; si seule l'écoute wildcard est possible, vérifier qu'elle ne couvre que ces deux cartes et que le pare-feu lie chaque source/port. Identité TLS : un nom strictement local au labo pointant, par fichier hosts distinct sur chaque client, vers son adresse relais ; SAN correspondant, CA et contrôle CRL locaux et accessibles indépendamment sur chaque segment, pas de DNS externe. Architecture exacte de distribution CRL et compatibilité des listeners à faire confirmer par le lot serveur : si indisponibles ou périmés, NO-GO. Connexion et certificats distincts par client, mTLS, association signée et ACL serveur par défaut deny.

Pour les futures adresses miniports VPN, réserver par exemple `198.19.10.1/24` et `.2/24`, sans passerelle ; distinctes des deux underlays. Ces adresses ne sont pas configurées ici. Les routes doivent montrer que le préfixe miniport passe exclusivement par l'interface Kermaria ; aucun chemin de contournement A↔B via les interfaces synthétiques. Tester séparément avant admission puis après arrêt du relais : échec dans les deux sens vers les deux IP de l'autre client, avec pare-feu ouvert uniquement pour le contrôle négatif convenu ; vérifier tables de routage, captures sur toutes les cartes, ARP/ND et compteurs. Un échec de ping seul peut être causé par un pare-feu et ne prouve pas l'absence de chemin. Vérifier aussi que chaque client atteint son propre endpoint du relais, DNS/hosts et UDP par une réponse de protocole authentifiée : un ping, ou l'acceptation d'un envoi UDP, ne démontre ni QUIC ni livraison.

## Images, signature et budget

Construire les deux clients depuis une image Windows Gen 2 propre, équivalente et autorisée, et le relais depuis une image Windows propre compatible avec le binaire, licences comprises ; aucune copie brute d'un AVHDX actif. Privilégier export cohérent d'une image de référence ou média vérifié hors des originaux ; le format, provenance, disponibilité, activation et compatibilité sont à confirmer. Les clones reçoivent VMId, MAC, nom et identités/certificats indépendants. Ne pas dupliquer les clés privées de QUAL ni sa configuration de confiance. L'image et ses fichiers de base sont figés et hachés avant usage ; les disques de travail et leur point de retour sont indépendants des originaux.

Maintenir Secure Boot, HVCI et autres protections à l'état de l'image approuvée, préférablement actifs. Une signature PowerShell ne qualifie pas un pilote kernel ; le package exact INF/CAT/SYS, ses hashes, la chaîne de confiance kernel et la compatibilité Secure Boot/HVCI doivent être vérifiés par la filière autorisée avant tout chargement. Aucune voie de signature ni installation n'est actuellement établie pour ces nouvelles VM : **NO-GO**, sans désactiver les protections ni contourner un refus. La source `70b1710` a deux builds MSBuild 0 mais pas d'INF/CAT générés dans cette campagne, SYS non signés ; elle ne prouve pas le chargement. L'agent exact doit être construit, identifié et validé séparément.

Dimension initiale à faire valider : C1 et C2 4 vCPU/8 Gio chacun ; relais 4 vCPU/4 Gio ; R 4 vCPU/8 Gio lors de sa vérification, soit 12 vCPU/20 Gio en campagne et 16 vCPU/28 Gio au maximum si les quatre tournent. Quatre disques de 64 Gio maximum logique chacun, plus staging, journaux, dumps et marge : seuil conservateur **400 Gio libres dédiés** sur le volume approuvé, à ajuster aux images réelles et à la politique de réserve du stockage ; pas une réservation effective. À 06:12 UTC, mémoire libre hôte instantanée ≈76,6 Gio, D: ≈383,2 Gio libres : D: ne satisfait pas ce seuil ; l'espace de E:/F: n'autorise pas leur utilisation et charge, croissance, rétention et politique de production restent à valider. Aucun engagement de capacité ni test de performance. Évaluer CPU, mémoire, IOPS, licences et temps d'export/restauration avant GO ; les 400 Gio sont un budget, pas une mesure de consommation.

## Retour arrière vérifiable sur copie — protocole proposé, non exécuté

**Préconditions :** approbation des identifiants, chemins, volume et méthode ; console indépendante ; seuils de capacité tenus ; image propre et provenance vérifiées ; aucune référence à disque parent actif de A/B/QUAL/serveur ; pas de matériel de production dans le périmètre. Inventorier les VM et leurs switch IDs, chaînes, protections, versions, services et hashes ; exporter les journaux et artefacts à conserver hors VM, sans secret. Consigner les UTC, codes natifs, hashes et état avant. Ne pas appliquer de checkpoint ancien aux originaux.

1. Après autorisation, créer une image de référence immuable et une copie de travail indépendante R, tous deux sur stockage approuvé ; vérifier par inventaire la chaîne complète, la non-identité des chemins et l'absence de parent mutable, la disponibilité de tous les fichiers, leurs hashes et une copie hors VM. Ne pas présumer qu'une copie à chaud d'un VHDX actif est cohérente. Démarrer R sans carte connectée, vérifier console, démarrage invité, versions, protections et état de référence ; enregistrer son VMId et les empreintes du support hors ligne. Prévoir récupération des clés de chiffrement **par l'opérateur**, sans les publier ; si impossible, arrêt.
2. Sur R seulement, créer un petit fichier témoin LAB_ONLY avec contenu et hash connus et consigner l'état initial. Créer un point de retour de R par la méthode approuvée et noter son ID, VMId, horodatage, état mémoire/disque et chaînes. Vérifier qu'il correspond exactement à R. Modifier ensuite le témoin, ajouter un second témoin, consigner leurs hashes et arrêter proprement R si la méthode retenue l'exige. Les deux témoins représentent des données volontairement jetables.
3. Restaurer **ce point de R par VMId et checkpoint ID**, jamais par nom seul. Attendre la fin et relever le code natif ; contrôler l'état de VM et la chaîne Hyper-V. Démarrer par console si nécessaire, toujours sans carte réseau : témoin initial présent avec hash initial, second absent, invité utilisable, services et protections identiques à la fiche, journaux d'erreur examinés. Exporter preuves hors VM et comparer explicitement. Si l'un manque, FAIL et aucune campagne destructive. Un seul essai concluant qualifie la méthode sur R uniquement : pour C1/C2/relais, créer et vérifier leurs points propres, puis démontrer une restauration sur copie équivalente de leur configuration avant toute action destructive. R n'est pas une preuve de restauration des originaux.
4. Pendant la future campagne, conserver des points de retour indépendants par VM et des preuves hors VM ; tout retour exige identification exacte, réévaluation des changements depuis le point et approbation de leur perte. En incident, arrêter les stimuli et les nouvelles actions, relever heure/VMId, préserver journaux et dumps sans supprimer de pilote ; si un chemin de fuite est détecté, l'opérateur **déconnecte uniquement les cartes des VM jetables identifiées** conformément au geste d'arrêt préautorisé, puis relève l'état. Si le geste n'est pas autorisé ou l'identité incertaine, laisser en état, isoler opérationnellement et escalader. Ne pas redémarrer ou restaurer automatiquement.
5. Pour un retour autorisé, arrêter proprement les services puis les VM jetables concernées selon la méthode validée ; préserver preuves et données utiles d'abord. Appliquer le point correspondant VM par VM, vérifier code, disque et état, démarrer isolément et comparer hash du témoin/artefacts, PnP, services, routes, protections et disponibilité. Le retour efface les modifications postérieures au point, y compris journaux locaux, configuration, clés et éventuellement état mémoire/sessions ; données non exportées perdues. Si comparaison incomplète, FAIL, garder la VM isolée et ne pas reprendre. Suppression finale de copies, checkpoints et switches : opération distincte après conservation des preuves et contrôle que chaque objet appartient au labo et n'est plus utilisé.

## Actions exigeant validation explicite, dans l'ordre

1. Hôte, volume, capacité/quotas, licences, images, méthode de sauvegarde/export cohérente et fenêtre d'intervention ; toute écriture Hyper-V sur SRV-01 et toute création/export/copie de VM ou disque.
2. Création des deux switches Private dédiés, création des quatre VM, branchement précis des quatre cartes et démarrage des seules VM jetables ; consignation des nouveaux VMId/MAC/switch IDs.
3. Configuration IP/hosts/pare-feu/PKI/CRL, installation et démarrage du relais, règles ACL et tests de connectivité/isolement bornés ; aucune connexion HOME.BZH.
4. Création du point, mutation des témoins et restauration **sur R**, puis points et vérification sur copies équivalentes aux VM utilisées ; périmètre, geste d'arrêt, rétention et perte explicitement acceptés.
5. Chaîne de signature kernel approuvée, confiance des certificats et paquet exact ; signature, import de confiance, installation/chargement de pilote et déploiement du service chacun dans le périmètre approuvé. Aucun contournement d'un refus ; aucune baisse des protections.
6. Campagne 10D native distincte après G1/G2 prêts ; 10E uniquement après G1–G3 PASS et autorisation dédiée, stabilité seulement après retour arrière vérifié. Suppression/restauration/déchargement/réinstallation et changements de protection ne sont pas implicitement autorisés.

## État des gates

| Gate | Verdict | Motif |
| --- | --- | --- |
| Plan | GO pour revue seulement | Schéma et procédure précis, non déployés. |
| G1 topologie | NO-GO | VM/switches, chemins négatifs et capacité autorisée non établis. |
| G2 pilote | NO-GO | Paquet exact, signature et chaîne kernel non établis. |
| G3 admission/données 10D | NO-GO | Relais, PKI et admission réels non prouvés. |
| G4 Ethernet 10E et G5 stabilité | NO-GO | Prérequis manquants ; retour sur copie non testé. |

Aucune VM, switch, interface, pilote, checkpoint, route ou ressource de production n'a été modifié pendant cette mission. L'inventaire est un instantané, pas un engagement sur l'état futur.
