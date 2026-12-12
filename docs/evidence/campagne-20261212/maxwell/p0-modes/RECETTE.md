# P0 · 1.0.24, reprise signée et Npcap en LAB · 12 décembre 2026

**NO-GO production.** Le serveur 1.0.72 et le client 1.0.24 ont été installés sur les VM privées P0 et Speed8. Le candidat client vient de 235b7a780fc058035fba7d6e6170c5d198b5f73f. Windows Installer a rendu 0. Les 1 118 fichiers installés correspondent au manifeste et les neuf binaires vérifiés séparément, dont Wintun, ont une signature Authenticode valide. [Reçu du candidat et de la CLI](client-1024-cli.json)

## CLI du client installé

Les commandes de statut, profils, cartes, diagnostics et OFF échangent avec le superviseur installé et rendent du JSON avec code 0. Le contrôle final retrouve Idle. La liste expose une carte TAP éligible. Le premier relevé exigeait du JSON sur stdout pour les refus et les avait marqués en échec. Le rejeu des seuls refus confirme les codes 2, 2 et 3, des diagnostics dédiés et expurgés sur stderr, stdout vide et état Idle avant et après. Deux périphériques réseau Wintun sont présents au prévol. Leur activation par une session et le trafic IPv4 L3 restent à éprouver. [Détail](client-1024-cli.json)

## Reprise du droit et de la CRL de recette

Le moteur 1.0.72 a démarré avec la révision 6 expirée en administration_only. La reprise avec le signataire historique, par le parcours de renouvellement autorisé, est observée en r7 avec état engine_rights_match et aucune différence des droits. La CRL TCP/8085 expirée renvoyait 503. Le renouvellement par la CLI PKI du LAB a avancé le numéro de 1 à 2, avec le même émetteur, les mêmes émissions et révocations. Le serveur et le client ont reçu HTTP 200 et le même SHA-256. Le registre et le point monotone actualisés ont été archivés en privé pour la restitution. [Relevé de reprise](p0-l2-bridge-renewals.json)

## Parcours L2 et premier refus L3

Le moteur charge les bibliothèques Npcap de Windows et ouvre le VLAN 61 de recette sur le commutateur Hyper-V privé. L’export L3 du compte L2 est refusé avec HTTP 409 et profile_access_not_applied. Le rattachement signé r8 du vrai TAP Speed8 au compte L2 existant a été vérifié dans le moteur. Le profil L2 officiel est approuvé et importé, le client se connecte en TLS/TCP et reçoit un bail IPv4 sur le TAP. La carte et le commutateur physiques ainsi que le 802.1Q sur le fil restent à qualifier. [État du pont, refus et bail](p0-l2-bridge-renewals.json)

L’option 2 du grant L3 et le transit vers le TAP du second hub nécessitent les MSI signés contenant le contrat complet. Les versions réservées sont serveur 1.0.73 et client 1.0.25, sous réserve d’intégration et de validation. Les contrôles de DNS, d’expiration, de rejeu et de continuité du témoin L2 sont distincts du premier refus d’export.

## Référence A1 avec le quota ordinaire signé en r8

TCP à un flux et UDP intérieur de 1 200 octets, un passage de 60 s par charge à chaque orientation. Sources initiatrices distinctes, état du pont, socket TLS et PID stables sur chaque série, plafond de 24 Gio tenu. [Mesures et OFF](npcap-a1-r8.json)

| Sens | TCP reçu | UDP 4 Mbit/s reçu, pertes | UDP 16 Mbit/s reçu, pertes | Deltas pont / hub |
| --- | ---: | --- | --- | --- |
| LAN virtuel → Npcap → TAP | 1,031 Mbit/s | 3,999 Mbit/s, 0 % | 9,574 Mbit/s, 40,170 % | 40 681 refus de quota en entrée, 989 captures hors taille, 40 681 au compteur de quota du hub |
| TAP → Npcap → LAN virtuel | 10,584 Mbit/s | 4,000 Mbit/s, 0 % | 9,418 Mbit/s, 40,420 % | 0 refus de quota en entrée, 13 captures hors taille, 42 936 au compteur de quota du hub |

Les compteurs couvrent chaque série de trois charges. Une cellule TCP isolée est nécessaire pour attribuer les captures hors taille au trajet ou à la charge. L’arrêt par la CLI installée a coupé la session active, déconnecté le TAP et laissé zéro socket vers le moteur. Les comparaisons des quotas signés doivent reprendre sur un couple constant, après la cellule Wintun prioritaire.

## Candidats installés 1.0.73 et 1.0.25

Les deux mises à niveau client et la mise à niveau serveur rendent le code MSI 0. Les contrôles rendent 2 396 fichiers concordants sur le serveur et 1 118 sur chacun des clients. La révision r9 des deux hubs est appliquée, puis son renouvellement r10 est vérifié champ pour champ par la reconstruction du hash r9. [Reçu du couple installé](grant-and-npcap-r10-1073.json)

L’export L3 sans signataire répond HTTP 409. Après configuration du signataire dédié, son empreinte SPKI publique est confirmée par la gestion et l’export réussit. Le client refuse la revue héritée et une empreinte d’approbation divergente, puis accepte l’import explicite. À ON, le moteur journalise un refus d’émission du droit réseau Password. Le TAP de transit atteint l’écoute TCP, puis la source transport est refusée par la liste attribuée à cette instance. Après les deux tentatives, les clients répondent à OFF et reviennent au repos. [Refus et états](grant-and-npcap-r10-1073.json)

Le contrôle L2 du pont Npcap est réussi sur le même couple après remise en ligne du pair DHCP. Révision r10, socket TLS et PID stables sur chaque série. TCP reçu de 1,048 et 10,508 Mbit/s selon le sens. L’UDP à 4 Mbit/s passe sans perte. À 16 Mbit/s offert, les pertes atteignent 40,123 et 40,702 %. Le retour à OFF laisse zéro socket de session. [Fenêtres de 60 s et compteurs](grant-and-npcap-r10-1073.json)

## Comparaison des quotas signés en Npcap

Serveur 1.0.73 et client 1.0.25 constants. Le quota du pont en r11 et celui du sujet en r13 sont testés séparément. Chaque opt-in porte 2 000 trames unicast par seconde. Le retour aux deux réglages ordinaires est relu en r14 avant le rejeu. Les six séries gardent chacune le même PID, la même révision et la même socket. Durée de 60 s par charge, UDP intérieur de 1 200 octets, TCP à un flux. [Mesures, compteurs et OFF](npcap-1073-quota-comparison.json)

| Sens et étape | TCP reçu | UDP 16 Mbit/s reçu | Pertes UDP |
| --- | ---: | ---: | ---: |
| LAN → TAP, ordinaire r10 | 1,048 Mbit/s | 9,519 Mbit/s | 40,123 % |
| LAN → TAP, quota pont r11 | 1,031 Mbit/s | 16,000 Mbit/s | 0 % |
| LAN → TAP, ordinaire rétabli r14 | 1,048 Mbit/s | 9,481 Mbit/s | 40,757 % |
| TAP → LAN, ordinaire r10 | 10,508 Mbit/s | 9,385 Mbit/s | 40,702 % |
| TAP → LAN, quota sujet r13 | 19,915 Mbit/s | 15,997 Mbit/s | 0 % |
| TAP → LAN, ordinaire rétabli r14 | 10,502 Mbit/s | 9,548 Mbit/s | 39,671 % |

À 4 Mbit/s offerts, l’UDP passe sans perte sur les six fenêtres. Dans le sens LAN vers TAP, le quota pont supprime les pertes UDP à 16 Mbit/s et les refus de quota de la série. Le TCP et les captures hors taille, 980 à 992 par série, demeurent du même ordre. Les preuves concernent le LAN virtuel isolé et un vrai pont Npcap. La cellule physique 802.1Q et un témoin SoftEther de trajet équivalent restent ouverts.

Sur la r14 conservée, le contrôle du MSS sur la seule socket donne deux fenêtres TCP de 60 s LAN→TAP, sous la même politique et avec les deux MTU d’interface à 1 500. À MSS effectif 1 460, le débit reçu est 2,460 Mbit/s et 1 964 captures sont hors taille. À MSS 1 200, le débit reçu est 0,853 Mbit/s et 974 captures restent hors taille. Les deux fenêtres n’enregistrent aucun refus de quota du pont ni du hub. Le MSS borné ne rétablit pas le débit dans cette mesure. Le diagnostic isole un écart de capture distinct du quota et laisse ouverte la cause de chaque indication hors taille. Les débits de cette sonde et d’iperf sont consignés comme mesures différentes. [MSS effectif, octets et compteurs](npcap-1073-socket-mss.json)

## Serveur 1.0.74, témoin L2 et diagnostic Windows

Le serveur 1.0.74 rend le code 0 en mise à niveau et en installation neuve. Les 2 396 fichiers concordent après chaque installation. Sur l’instance existante, la séparation des délais laisse le moteur émettre le grant et ouvrir la session. Le premier client 1.0.25 échoue ensuite sur une exception de configuration, puis son OFF retire la session. [Diagnostic serveur et client](grant-1074-diagnostic.json)

Une instance de fixture fraîche autorise explicitement deux pairs au provisionnement. Le vrai TAP du second hub est admis. Son adresse statique est configurée par l’opérateur sur la carte attribuée. Sur l’autre client, Wintun monte et reçoit brièvement l’IPv4, puis le service revient en défaut. Le retrait du seul DNS du grant est publié et appliqué à chaud en r3. Le TAP témoin garde son PID, sa génération et son socket. [Témoin et application r3](fresh-1074-l2-witness-and-nrpt.json)

Le rejeu du profil sans DNS est arrêté avant création d’interface. Le journal DNS protégé subsiste, tandis que les lectures locales et effectives rendent zéro règle de la fixture. La méthode CIM directe appelée par le client rend un résultat nul pour les deux inventaires. Le diagnostic reste borné à ces observations. La reprise du journal exige une preuve d’absence par les interfaces officielles. [État du journal et du client](fresh-1074-l2-witness-and-nrpt.json)

L’IPC installé relève OpenVPN indisponible avec enregistrement Community absent et SSTP désactivé avec fournisseur en attente d’intégration. Les charges utiles WireGuard, IKEv2 et L2TP/IPsec sont présentes, avec configuration et autorisation à établir. La passerelle native n’est pas provisionnée dans cette fixture. [Catalogue natif installé](fresh-1074-l2-witness-and-nrpt.json)

### Transit natif L3 sur 1.0.74 / 1.0.26, route signée seule

Le MSI client a préservé à l’octet près le journal DNS protégé créé sous 1.0.25 et les 1 118 fichiers du candidat correspondent au manifeste. Après ON à partir du même profil explicitement approuvé, le client 1.0.26 a réconcilié son journal via son propre contrôle d’absence locale et effective. Wintun est monté avec l’IPv4 de la paire signée. Windows a sélectionné la route /32 sur Wintun vers le vrai TAP au second hub. Le client TAP 1.0.25 et le serveur signés étaient ceux du prévol de la fixture à deux hubs.

Les deux extrémités ont chacune initié un envoi d’1 Mio. Les empreintes SHA-256 sont égales à l’envoi et à la réception dans les deux sens. La destination testée hors du grant est sans route. Les règles et la route retour propres à la mesure sont retirées. La révision testée contient la route seule. [Preuve normalisée et empreintes des reçus privés](wintun-tap-1074-1026.json)

La r4 réintroduit uniquement le DNS du sujet L3 et son application à chaud est relue au moteur. L’ancienne session Wintun se ferme et ses adresse, route et socket disparaissent. Le témoin TAP garde le même PID moteur, la même génération et le même socket. Le nouveau profil, approuvé avec la clé attendue, donne `signed_dns_restitution_unavailable`. Aucun adaptateur, route, règle NRPT ni nouveau journal n’apparaît pendant ce refus. OFF renvoie Idle. **GO de recette LAB avec la route seule. NO-GO pour le DNS signé sur le fournisseur Windows testé.** [Retrait, continuité et refus natifs](wintun-dns-refusal-1074-1026.json)

En r5, la suppression de cette seule règle est de nouveau observée au moteur. Le profil de la nouvelle révision est approuvé et réadmis sur un nouvel adaptateur Wintun. La paire et la route redeviennent effectives. La même session TAP est conservée pendant l’application.

Sur la route r5, chaque extrémité initie trois charges de 60 s. La MTU des deux interfaces est 1 500 et les huit échos par sens sont reçus à une médiane de 1 ms et un p95 de 3 ms TAP→Wintun et 2 ms Wintun→TAP. La charge UDP de 1 200 octets et les envois TCP à un flux sont identiques dans les deux sens. [Mesures et métrologie](wintun-long-r5.json)

| Sens | TCP reçu | UDP 4 Mbit/s reçu et pertes | UDP 16 Mbit/s reçu et pertes |
| --- | ---: | ---: | ---: |
| TAP → Wintun | 10,860 Mbit/s | 3,999 Mbit/s · 0,012 % | 9,534 Mbit/s · 40,394 % |
| Wintun → TAP | 10,470 Mbit/s | 3,996 Mbit/s · 0,092 % | 9,512 Mbit/s · 40,000 % |

Les mesures portent sur le trajet routé isolé au quota ordinaire. Les deux opt-ins signés ont été exercés dans le scénario de pont L2. Les processus et règles de mesure et la route retour temporaire sont retirés. Après OFF, Wintun ne conserve aucune adresse ni route de fixture, aucun socket et aucune règle DNS.

### WSS direct sur la même route signée

L’écoute WSS est ajoutée par la gestion officielle sur le transport privé et le témoin TLS/TCP conserve son socket. Le premier ON échoue avant admission. Le TCP vers la nouvelle écoute expire alors que le listener du moteur est lié et que le TCP vers l’écoute historique répond. La règle Windows de fixture est étendue par un objet distinct, limité au moteur signé, à l’interface privée et aux deux pairs attribués. La réimportation du même document donne `profile_exists`. Le rejeu utilise donc le profil déjà approuvé, avec contrôle de ses octets et de sa disponibilité au superviseur.

Le superviseur installé observe `wss_data`. La paire Wintun et sa route /32 atteignent le même TAP, avec un envoi indépendant d’1 Mio contrôlé par SHA-256 dans chaque sens et aucune route hors droit. OFF retire les adresses, la route et les sockets. [WSS direct et dépendance du pare-feu](wintun-wss-direct.json)

La revue explicite du profil de proxy conserve le même signataire, le même sujet et la même révision. Le proxy autorisé reçoit une seule demande vers la cible prévue, rend HTTP 200 et ouvre un seul amont. Le transport `wss_data` est observé sur le client installé. Deux transferts de 1 Mio passent avec identité des SHA-256. OFF rend Idle et retire les adresses, routes et sockets. De son côté, le proxy retire son écoute et sa règle temporaire. [WSS L3 et CONNECT 200](wintun-wss-connect.json)

En refus 407, le même profil déjà approuvé n’obtient aucun amont. Windows relève le client en défaut sans adaptateur actif, sans route et sans socket direct observé vers l’écoute WSS. OFF rend Idle, l’écoute et la règle du proxy sont retirées. Le témoin L2 en TLS/TCP est relu à la même génération, avec le même socket et le même PID moteur. [WSS L3 et CONNECT 407](wintun-wss-connect-407.json)

Le profil officiel TLS/TCP distinct est revu avec le proxy attribué. Le proxy accepte l’unique demande vers l’écoute TLS/TCP et ouvre un amont. Le superviseur observe `tls_tcp`. Les deux transferts de 1 Mio passent avec les mêmes empreintes au départ et à l’arrivée. OFF et restitution du proxy passent. [TLS/TCP L3 et CONNECT 200](wintun-tls-connect.json)

## Restitution du LAB

Les quatre invités de cette recette ont retrouvé leurs points d’origine à l’arrêt. La filiation de chaque disque et les interfaces attendues ont été vérifiées. Les points des candidats L2 et L3 sont conservés à froid, ainsi que le dernier état de continuité CRL. La réserve du LAB revient à 12 Gio sur 24 après un maximum de 24 Gio. [Reçu de restitution](restitution-p0-native.json)

## Rejeu natif du couple 1.0.75 / 1.0.27

Les deux mises à niveau du LAB rendent le code MSI 0. Le moteur, le superviseur, l’Agent et Wintun correspondent aux empreintes signées. Les 2 396 et 1 118 fichiers installés concordent. Après démarrage du diffuseur CRL manuel de la fixture, le client voit HTTP 200 et les lectures confirment les dates de validité de la feuille et les empreintes présentes dans le profil et le moteur. Le TAP utilisant l’ancien profil r2 remonte `authentication_or_security_failure`. Sur ce tour, le journal expurgé montre une ouverture puis une fermeture de la session en 49 ms. Le profil L2 r5 réexporté et approuvé reste admis, et le client Wintun 1.0.27 a réutilisé son profil r5 après KEEP.

Sur la route /32 signée, les deux initiateurs transfèrent chacun 1 Mio avec les empreintes concordantes. La destination hors droit reste sans route. OFF rend les deux clients Idle et retire les adresses, routes et sockets détenus par Wintun. [Candidats installés, événements expurgés et preuve TCP](wintun-1075-1027-native.json)


## Serveur 1.0.76 et quota signé de la seule paire routée

Le serveur est vérifié après mise à niveau, avec code MSI 0 et 2 396 fichiers concordants. Le client Wintun 1.0.27 conserve les 1 118 fichiers précédemment vérifiés, et le témoin TAP reste en 1.0.25. Le moteur 1.0.76 et le trajet de deux hubs restent constants. Un émetteur initie chaque essai, à 16 Mbit/s UDP offerts avec des charges de 1 200 octets durant 60 s. Les deux invités attestent le SHA-256 et la disponibilité du paramètre `UdpOnly` avant émission. Les règles, récepteurs et route retour temporaires sont retirés après chaque fenêtre.

| Régime observé | TAP vers Wintun | Wintun vers TAP | Augmentation des compteurs de refus de quota dans les deux hubs |
| --- | --- | --- | --- |
| A1 r5, quota ordinaire | 9,534 Mbit/s · 40,413 % de pertes | 9,554 Mbit/s · 40,584 % de pertes | 40 312 et 40 394 |
| B r6, quota signé de 2 000 trames/s par sens sur la seule paire /32 | 16,000 Mbit/s · 3 pertes, 0,003 % | 15,927 Mbit/s · 461 pertes, 0,461 % | 0 et 0 |
| A2 r7, retrait signé et retour au quota ordinaire | 9,520 Mbit/s · 40,486 % de pertes | 9,549 Mbit/s · 39,757 % de pertes | 40 660 et 40 458 |

L’application et le retrait signés ne changent que le budget de la paire déjà autorisée. Le témoin TAP garde son PID moteur, son socket et sa génération. Le client Wintun se réadmet avec le profil de révision courante et la seule route /32. Le premier lancement de B s’arrête avant trafic sur un contrôle du harnais privé resté à 1.0.25. Le rejeu contrôle explicitement la 1.0.27 et l’empreinte des octets du profil officiel déjà déposés. OFF Wintun est attesté sans adresse, route, règle DNS, journal protégé ni socket de fixture.

A2 termine le trafic et retire ses objets de mesure. La disparition d’un fichier d’accès du banc pendant le rejeu interrompt le relevé postérieur automatique. Les compteurs A2 sont relus 157,2 s après le dernier émetteur avec le moteur, la révision et les deux sockets identiques, avant OFF Wintun. Ils décrivent donc cet intervalle étendu. Les pertes résiduelles de B demeurent sans attribution individuelle. Le TCP avec quota signé et le trajet Npcap restent des qualifications distinctes. [Mesures et empreintes des reçus privés](wintun-routed-budget-1076-aba.json)


### Restitution après A2

Le fichier d’accès du pair TAP est constaté absent après la dernière fenêtre. Les MSI signés, le harnais et les preuves CRL requis sont présents. Les essais suivants sont arrêtés. Le relevé du moteur et OFF Wintun sont réalisés avec leurs accès dédiés. Le TAP est arrêté par l’intégration Hyper-V après contrôle du périmètre et du témoin encore admis. Le serveur enregistre ensuite zéro session et zéro socket de données. Le retour des quatre invités à l’arrêt vérifie les points d’origine, la filiation des disques et les interfaces. L’archive monotone CRL et les candidats froids sont vérifiés. La réserve revient à 12 Gio sur 24. Le retour par CLI et le DHCP du TAP restent sans observation directe pour cette phase. Le CONNECT L2 et le comparatif de polling Npcap 1.0.74 restent à rejouer. [Reçu du retour](restitution-p0-routed-1076.json)


## Dernier couple standard 1.0.78 / 1.0.29

Les deux MSI de la source commune `93eb69d7928130637576729e8263d1fa27cd111a` ont rendu le code 0 sur les invités isolés peuplés. Les 2 396 fichiers serveur et les 1 118 fichiers client concordent avec les cartes signées. Le superviseur client installé répond à status, profiles, adapters, diagnostics et OFF. Deux refus locaux donnent les codes 2 et 3, avec sortie standard vide et diagnostic sur la sortie d’erreur. L’état reste Idle.

Au premier démarrage serveur, SCM rend 1067 et le journal natif porte WinSock 10048. La publication r5 est intègre et valide, les trois liaisons hachées concordent. La gestion locale de la même instance écoute sur l’adresse du statut moteur. Le contrôle n’observe aucune socket TIME_WAIT sur ce port. Après vérification du choix dynamique de l’adresse, d’un état initial sans session ni changement en attente, le redémarrage du seul service de gestion de la fixture change son PID et son port. Le port du statut est libre. Les octets de configuration et du manifeste, ainsi que l’empreinte r5, restent identiques. Le démarrage moteur normal permet ensuite de relire la r5 appliquée. [Installation et démarrage natifs](standard-1078-1029-startup.json)

Le diffuseur HTTP de la CRL de feuille TLS, configuré en démarrage manuel, est revenu par le parcours de la fixture. Les deux invités clients voient HTTP 200 et le même SHA-256 de la publication approuvée de numéro 1. La fixture utilise Password sans PKI locale de certificats client. L’archive monotone de l’autre autorité de recette reste une preuve distincte. L’export du profil TAP de révision 5 est attesté. La preuve de trafic du couple précédent reste celle du serveur 1.0.76 et du client 1.0.27 avec le pair TAP 1.0.25.


Le lanceur ayant déjà chargé le créneau initial, son garde horaire est atteint après l’export du profil TAP et avant ON. La restitution est engagée pendant la prolongation. Aucun ON ni transfert n’est attribué à 1.0.78/1.0.29. Le client Wintun et le TAP acceptent OFF depuis Idle et restent sans socket de données. Le TAP retrouve DHCP après retrait de son adresse temporaire. Les quatre invités reviennent à leurs points d’origine à l’arrêt. La filiation des disques, les interfaces, les candidats froids et l’archive CRL monotone sont vérifiés. La réserve revient à 12 Gio sur 24. [Reçu du retour](standard-1078-1029-restitution.json)
