# Qualification nocturne Kermaria VPN — 4 décembre 2026

Échéance cible à 07 h 00, heure de Paris. Périmètre DEV/LAB isolé. Les preuves datées sont conservées même lorsque le parcours reste bloqué. Chaque `PASS` porte uniquement sur le critère de sa ligne.

## Galileo — SSL-VPN L2

Serveur `KVP-SSL-SRV2`, moteur DEV 1.0.55. Client `KVP-P0-CLONE1`, DEV 1.0.19. Source des deux composants `e5530226d9f545b17cd8837a5fdb824de7d6b2b8`.

| Critère | Verdict | Preuve native ou obstacle |
|---|---|---|
| Signature du payload DEV vérifiée | PASS | L’inventaire des 2 392 fichiers et le CMS détaché ont été vérifiés après transfert. Manifeste SHA-256 `4144E6E9570D0B4C26DA9C4A4033E1E161C2F00FEC4A25BC50A3E151F04562C7`. Les quatre exécutables principaux examinés sont `Valid`. |
| Chaîne et révocation sous LocalSystem | PASS | Deux certificats, aucun statut de chaîne, usage signature de code, `Online / ExcludeRoot / NoFlag`. |
| Moteur SSL-VPN démarré et vérifié | PASS | L’API produit a renvoyé `Running` et `engineVerified=true`, opération `0cfc358fc27341a597c8e20e40ed084b`. |
| Certificat TLS chargé | PASS | À 22 h 41 min 30 s le 3/12, le moteur a rapporté l’empreinte DER attendue `23C855B992D2A85D7C62A31AE0A3A5DE74DF851E73938499C96E80D23A4E09A9`. |
| Droits Password L2 appliqués | PASS | Le moteur rapporte le compte LAB et la liaison TAP appliqués. |
| Pont Npcap ouvert sur VLAN 61 | PASS | À 23 h 19 min 55 s le 3/12, port `open` sur la MAC LAN LAB `00-15-5D-00-D4-88`. Le pilote Npcap est `Running`. |
| Politique r3 appliquée | PASS | Révision 3 `applied`, SHA-256 `f020d73c47b434783b64f13b69c72856935e89545349e258815e3dfaebea42cd`. |
| Profil r3 exporté et transféré au clone | PASS | Export produit et empreinte identique à destination `B7A4C31DA8FEB60FA2394C9BE9D9006073DB5BB82FDC4E7FC8CCBA145C84A81E`. |
| Import du profil réussi | PASS | À 23 h 32 min 42 s le 3/12, le service client a relu le profil `95a7b7dc0401470bacb59f77daf0c59c`, état `Idle`. |
| Connexion depuis ON, mode simple | PASS | Le 5/12, après la reprise du TAP avec conservation du journal, le propriétaire utilise ON depuis le mode simple et observe « Connecté » à 11 h 33. `Connect accepted` à 11:32:54, TLS/TCP à 11:33:00, TAP `Up` et DHCP. Le moteur de référence observe une génération active sous r3. [Reçus de reprise et du ON, commits `4c9ef221` et `afa7f7c8`](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/on-graphique-20261205/RELEVE.md>) |
| Attribution DHCP et résolution DNS | PASS | Le TAP a reçu `10.193.72.101/24` par DHCP. Le pair confirme le bail `Active`. Le DNS attribué est `10.193.72.2`, qui a répondu en TCP à la requête SOA pour `ssl-p0.test`. |
| Trafic client–LAN bidirectionnel | PASS | Les routes observées utilisent TAP côté clone et la carte du LAN privé côté pair. À 09 h 55 min 45 s, deux réponses ICMP dans chaque sens, échange DNS/TCP depuis le clone et écho TCP initié par le pair, avec validation du contenu aller-retour. |
| Déconnexion depuis OFF | PASS | Le clic OFF est observé dans VMConnect à 12 h 58. L’interface passe de « Connecté » à « Déconnecté » et l’audit du client confirme `Disconnect accepted` à 12 h 58 min 40,942 s. |
| Restitution des paramètres réseau du VPN | PASS | À 12 h 59 min 25 s après OFF, `Idle`, TAP déconnecté, DHCP actif, IPv4 APIPA, DNS et routes VPN retirés. La carte physique conserve `192.0.2.3` et `10.193.71.3`. |
| Reconnexion automatique après interruption | PASS | Coupure à 12 h 28 min 58 s, ancienne session fermée et FDB purgée à 12 h 29 min 06 s. Nouvelle session automatique à 12 h 29 min 24 s, sans nouvel ON. DHCP renouvelé à 12 h 29 min 25 s. DNS/TCP SOA vérifié et trois ICMP sur trois dans chaque sens avec les règles LAB temporaires retirées ensuite. Transfert TCP intégral de 1 Mio vérifié dans les deux sens. |

Source de Galileo dans le worktree SSL : `docs/evidence/ssl-p0-clone-install-20261202/SERVER-DEV-L2-R3.md`.

Le provisionnement DEV de l’accès IPC réutilise `client-access.json`. Son journal protégé permet un retour arrière. Les 35 contrôles sur fixtures sont passés. La signature du composant de maintenance est `Valid` sur le poste opérateur et `UnknownError` sur le clone, où la chaîne de signature de ce composant n’est pas reconnue. Les modifications DEV sont locales, sans construction de MSI.

Le compte VPN est `ssl-dev2-user`. La référence opérateur DPAPI sur RDC‑07 est `.tmp/ssl01/vpn-lab-credential-fbde1e9410964186947e0b6c5e794fd2/vpn-lab.cred.xml` dans le worktree SSL. Elle a été chargée sous l’identité opérateur et contient une `SecureString` non vide. À 08 h 06 min 32 s, Windows a refusé le lancement du témoin DEV dans la session limitée du clone (`UnauthorizedAccess`, événement PowerShell 4100, exécution des scripts désactivée), avant validation de tout accès au service et avant tout transfert du secret. Le dernier clic ON constaté avait ouvert le dialogue Password. Un mode d’exécution explicitement autorisé ou une soumission manuelle des identifiants reste nécessaire avant les essais VPN.

Au prévol de la reprise du 4 décembre, le clone rendait `accepted`, `Idle`, un profil présent, TAP déconnecté et IPv4 APIPA `169.254.46.186`. Le flux TCP 443 échouait alors que la CRL HTTP répondait 200 et que le processus enfant Kermaria écoutait sur `10.193.71.1:443`. Les deux VM sont attachées au commutateur privé `KVP-SSL-D2-TRANS`. La règle `KVP-SSL-D2-TLS-443-CLONE` ajoutée dans l’invité SRV2 est limitée au processus Kermaria DEV, au profil Public de l’interface de transport et au flux `10.193.71.3 → 10.193.71.1:443`. Le test TCP avant/après passe avec la source `10.193.71.3`. Ce test établit la joignabilité du point d’écoute. La validation TLS et l’admission VPN restent distinctes.

Le témoin natif Authenticode signé sur RDC‑07 a été admis sur le clone par le chemin normal des exécutables Windows, sans modifier la politique PowerShell `Restricted`. Le témoin a vérifié le SID interactif et l’identité du service du pipe, le profil r3 et son empreinte active, et utilisé le secret LAB par DPAPI et IPC local. La première tentative reproduit `configuration_or_evidence_invalid` alors que le profil attendait `OpenVPN TAP-Windows6` et le TAP correspondant au GUID et à la MAC du banc portait l’alias localisé `Connexion au réseau local`. Ce seul alias a été aligné sur le profil. La tentative suivante a envoyé trois requêtes DHCP jusqu’au LAN. Trace Pktmon sur la seule interface LAB, port UDP 67/68, fichier `C:/Kermaria-DevLab/ssl-l2-dhcp-5dae0934d2bf453ca0ba601442dae7bf/dhcp.txt` sur SRV2, SHA-256 `B2EA2EF45F050AA002375CE7E4DC47F590278260D7FEE31C585AB838FEF76B5F`.

L’accès historique du pair a été autorisé et a confirmé le service DHCP, l’étendue `10.193.72.0/24` et la liaison `10.193.72.2`, tous actifs. Le relais d’adresses MAC a été activé à 09 h 51 min 39 s sur la seule carte `LAB-LAN` de SRV2, MAC `00-15-5D-00-D4-88`, sur le commutateur Hyper‑V privé `KVP-SSL-D2-LAN`. Le bail puis le trafic ont été observés après ce changement. Les règles de pare-feu ajoutées pour les essais ICMP et l’écho TCP ont été limitées aux deux adresses du banc et retirées après l’essai. Un prévol ultérieur de connexion s’est arrêté avant une seconde coupure, avec `authentication_or_security_failure`. Ce motif regroupe plusieurs contrôles et aucune cause précise n’en est déduite.

Pour la reconnexion, une instrumentation ciblée journalise le type et le code des causes de l’erreur agrégée, sans modifier la décision de reprise ou les contrôles de nettoyage. Le composant Agent compile en Release sur la source exacte e553 et la fixture ciblée d’état de session passe. L’empreinte de la DLL de diagnostic `8DEE41413314C9DFC3C0EE4AC7D11412FA2BB896F872C1950A2230EF7F83F4C0` concorde entre RDC‑07 et le dossier de staging protégé sur le clone. Authenticode retourne `Valid` sur RDC‑07 et `UnknownError` sur le clone. Cette DLL reste en staging et le service client utilise toujours le candidat précédent.

La copie DEV a ensuite été signée sur DEV2 avec la clé LAB existante et reçue sur le clone au SHA-256 `B09C8FAB6CA20713E0D47C8A6B05370E3D1253AD84CE332D91B044268CEAC70A`. La seule CA LAB DER `BDE94A47EE6D63B6A54787442B75776D1E850AA5451147766CA275C63DF56DAF` et la CRL publique vérifiée ont été importées dans les magasins machine du clone isolé. Authenticode observe `Valid`. À 10 h 43 min 18 s, le contrôle natif sous `LocalSystem`, `Online / ExcludeRoot / NoFlag`, EKU signature de code, retourne deux éléments sans erreur. La tâche de diagnostic a été retirée. La bascule du composant et le nouvel essai de coupure suivent ce contrôle.

Le premier démarrage de la copie a échoué, puis le service d’origine et son SDDL ont été restaurés. Le diagnostic suivant a isolé un écart de versions d’assemblage entre la DLL et ses dépendances. La compilation corrigée, avec des versions d’assemblage `1.0.0.0`, a démarré le service tunnel à 11 h 03 min 31 s dans la copie DEV signée. Le nouvel essai a montré deux tentatives automatiques et une erreur d’authentification ou de sécurité. À 11 h 07, le lien était revenu, TCP 443 répondait et la CRL TLS était accessible avec l’empreinte attendue. L’instrumentation qui distingue négociation TLS, révocation, admission et fermeture a ensuite démarré dans une copie signée à 11 h 25 min 06 s. Le refus suivant a été localisé à `vpn_admission` à 11 h 25 min 33 s. Le moteur a conservé l’ancienne session sur le port logique `2443583383` jusqu’à `local_account_access_expired` à 11 h 25 min 38 s, plus de 21 minutes après la coupure de 11 h 04. La trace établit la présence de cette session pendant le refus. Elle ne distingue pas un refus d’admission pour session concurrente d’un arrêt par le broker avant ce contrôle.

Le moteur DEV signé qui active les sondes TCP du noyau sur les connexions KVP4 directes a franchi la vérification des 2 392 entrées, du CMS et de la révocation sous LocalSystem. En recette native, le moteur a fermé la session devenue inaccessible neuf secondes après la coupure, puis libéré ses entrées FDB. Le client s’est arrêté avant l’auto-reconnexion, avec perte du lien confirmée, fermetures du transport et annulation de tâche. La correction cliente ne classe comme attendue que l’annulation du worker par son propre jeton et conserve les erreurs concurrentes. Nouveau binaire client avant signature SHA-256 `B96EBC22DED83B4FE10CA0591C6F3494F307F6815C77ACC375C2A7FF3D91311A`.

Le retest avec la DLL cliente DEV signée et vérifiée sous LocalSystem confirme la reconnexion automatique et un nouveau bail DHCP. Deux sondes ICMP du pair vers le clone ont expiré après la reprise, cause indéterminée. Le contrôle DNS/TCP et le nouvel arrêt/restauration après reprise restent non exécutés après le refus d’identifiants PowerShell Direct du compte standard sur `KVP-P0-CLONE1`. La console VMConnect affiche le bureau interactif et le dialogue graphique Password reste ouvert, sans soumission. Le client était `Connected` au dernier relevé natif réussi. [Preuve agent SSL dans le worktree](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/SERVER-DEV-L2-R3.md>)

## Turing — Site-à-site IPsec

Invité Windows `KVP-IPSEC-S2S-DEV2`, pair Linux strongSwan et deux clients LAN existants. Payload DEV dérivé de 1.0.62, manifeste SHA-256 `A75E749BD4A012557B7A149326B4DE156C239E034E9EC1EC7A12BE4A8BAE02C3`.

| Critère | Verdict | Preuve native ou obstacle |
|---|---|---|
| DEV2 démarrée et accessible | PASS | Session Windows `KvpLabAdmin` confirmée le 4/12 à 00 h 05 min 29 s. |
| Pair strongSwan Linux configuré | PASS | À 07 h 32 le 4/12, strongSwan est actif et le profil `kvp-dev2-peer` est chargé en IKEv1/PSK avec les sélecteurs LAB attendus. |
| Clients LAN disponibles | PASS | À 07 h 32, accès SSH strict aux deux invités et routes LAN attendues relues. Le trafic par tunnel reste à éprouver. |
| Transfert IPv4 actif | PASS | Transfert Windows constaté actif. À 07 h 34 min 17 s, Carver a activé le transfert à l’exécution sur le seul `kvp-ipsec-dev-peer` et relu `net.ipv4.ip_forward=1`, SSH code `0`. |
| Diffuseurs CRL opérationnels | PASS | Les deux points locaux répondent HTTP 200 le 4/12 à 00 h 05 min 29 s. Ce relevé porte sur leur disponibilité. |
| Services Kermaria démarrés | PASS | Les deux services DEV2 sont `Running` au même relevé, et l’endpoint public répond HTTP 200. |
| Politique signée valide effectivement appliquée | PASS | Le moteur observe la r3 au SHA-256 `6dfe547853670a2e195b3d1ed5a261d841529d498bf34a8d6f2b884f9f8541f5` à 09 h 40 min 55 s puis confirme à 09 h 41. À 09 h 44 min 51 s, le reçu confirme `outcome=applied` pour la même révision et empreinte. |
| Tunnel IKEv1/PSK activé | PASS | Activation du premier tunnel `ipsec-dev-tunnel` par le produit et nouvelle génération après reprise du crash contrôlé. |
| Association IKE établie | PASS | Même IKE SA IKEv1 observée sur DEV2 et le pair strongSwan Linux. |
| CHILD SA établie | PASS | SPI CHILD réciproques observés sur les deux extrémités pour les sélecteurs `10.245.233.0/24 ↔ 10.245.232.0/24`. |
| Trafic bidirectionnel réel entre les LAN | PASS | 3/3 ICMP et un écho TCP dans chaque sens avant et après reprise. Au premier passage, la même CHILD SA Linux gagne 16 paquets et 1 126 octets par direction. Après reprise, +17 paquets dans chaque sens. Les compteurs `swanctl` Windows restent à zéro avec ce backend. |
| Absence de communication directe hors tunnel | PASS | Après terminaison contrôlée de la gestion et sortie du démon, les deux refus sont restés présents malgré la route encore installée. Les sondes échouent sans paquet en clair correspondant sur `wan0`. Après reprise, l’arrêt normal par l’API retire la nouvelle génération et sa route attestée, avec zéro paquet en clair correspondant aux sondes. |

Source de Turing dans le worktree IPsec : `docs/evidence/site-to-site-20261202/DEV2-NOCTURNE-20261204.md`, commit `730f0e5e`.

La sonde WFP démontre qu’un contexte transport inerte créé depuis une session ordinaire et associé à un filtre dynamique disparaît à la fermeture de la session propriétaire du filtre. La variante tunnel testée échouait sans filtre ou sur le filtre `BLOCK` inerte. L’extension ciblée autorisée conserve les filtres IKE dynamiques, crée les contextes SA via un handle distinct et laisse les refus de transit indépendants des processus. Les preuves natives de fermeture, de retrait de la route attestée et de reprise figurent dans `b7ef4f24`. DEV2 a été rendue avec le tunnel `inactive`, les refus en place, sa route retirée et la révision 3 toujours `applied`. Le candidat DEV signé dérivé de 1.0.62 modifie deux fichiers sur 2 392.

## Carver — Disponibilité et décisions externes

- À 00 h 10, SRV-01 allouait **17,73 Gio sur le plafond de 24 Gio** au LAB et disposait de 54,57 Gio libres. Le relevé du 4/12 à 09 h 18 confirme **17,80 Gio alloués**. DEV2, le pair et les clients étaient en marche. Les trois segments WAN DEV, LAN A et LAN B sont des commutateurs privés.
- **SSH vers le pair Linux.** Le propriétaire a autorisé la correction de l’accès pour `KvpLabAdmin`. Turing a corrigé le propriétaire et la DACL du seul `dev2_ed25519`. À 07 h 32, les trois sessions SSH épinglées ont retourné le code `0`. La clé privée et l’épinglage des clés hôte sont conservés.
- **Accès administrateur produit DEV2.** L’authentification `devadmin` via l’API native a réussi avec la référence DPAPI opérateur. La maintenance ciblée a protégé et réattesté le paquet moteur au chemin SCM existant et repris le reçu r3 exact. Les politiques signées restent à la charge de Kermaria.

## Bilan chiffré du mandat 13 h 30

Le débit utile est calculé à la réception en Mbit/s décimaux. Les mesures sont séquentielles par tunnel, avec des volumes différents pour SSL et IPsec. Aucun chiffre fiable de pertes ou de retransmissions n’est disponible pour ces mesures.

| Tunnel | Sens | Octets reçus | Durée | Débit utile |
|---|---|---:|---:|---:|
| SSL L2 | Clone `10.193.72.101` → pair `10.193.72.2` | 1 048 576 | 0,3878133 s | 21,63 Mbit/s |
| SSL L2 | Pair → clone | 1 048 576 | 19,3661726 s | 0,43 Mbit/s |
| IPsec IKEv1/PSK | LAN A `10.245.233.2` → LAN B `10.245.232.2` | 268 435 456 | 5,608824 s | 382,876 Mbit/s |
| IPsec IKEv1/PSK | LAN B → LAN A | 268 435 456 | 5,665773 s | 379,027 Mbit/s |

Sur SSL, les octets reçus du transfert complet ont été vérifiés par SHA-256 dans les deux sens. Le passage de 4 Mio a donné 13,12 Mbit/s vers le pair. Les retours de 4 et 16 Mio ont dépassé le délai et ne donnent aucun débit complet. Sur IPsec, `iperf3` était absent des deux clients. Les mesures de transfert TCP ont été corrélées aux deltas des compteurs Linux de la même CHILD SA, tandis que les compteurs Windows restent à zéro avec ce backend.

Les essais IPsec se sont terminés à 12 h 52 min 51 s. Tunnel inactif, route retirée, deux refus WFP présents et r3 appliquée. Les essais SSL se sont terminés à 13 h 01, avant l’échéance d’arrêt des essais de 13 h 25. OFF graphique et restitution sont vérifiés. À 13 h 01 min 46 s, le compte VPN LAB a été renouvelé de la révision 1 à 2, avec le même sujet. SRV2 observe zéro session et r3 appliquée. La référence DPAPI renouvelée est hors Git. Les règles et écouteurs de test ont été retirés. RDC‑07 reste allumé.

Le correctif WPF du bandeau efface le refus de connexion obsolète seulement lorsqu’un statut de session accepté confirme que le même profil est connecté. Les refus de politique, de déconnexion et d’autres profils restent visibles. Le conflit de nom `CS0136` dans la fixture a été corrigé. Compilation Release et tests client ciblés réussis localement. Le correctif demeure en source et n’a pas été déployé sur la VM.

[Preuves SSL du mandat](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/releve-1330-20261204/RELEVE.md>) · [Preuves IPsec du mandat](<../../../../Kermaria VPN IPsec/docs/evidence/site-to-site-20261202/DEV2-NOCTURNE-20261204.md>)

## Relevé final de performance du mandat 13 h 12

La référence complète SSL sur 1 Mio par sens reste **21,63 / 0,43 Mbit/s**. Le nouveau transfert de 1 Mio atteint **27,07 Mbit/s** vers le pair, puis s’arrête au retour avec **786 940 / 1 048 576 octets reçus** avant le délai. Pendant la rafale, SRV2 journalise 69 `bridge_delivery_queue_full` sur le port de pont 1 et 56 `delivery_queue_full` sur le port de session 2443583383. Le contrôle avec retour espacé de 8 Kio toutes les 3 ms mesure **42,78 Mbit/s** vers le pair et **1 045 336 / 1 048 576 octets** au retour. Aucune saturation de ces files n’est journalisée dans cette fenêtre. Le retour reste incomplet et n’a pas de débit intégral mesuré. Les files sont impliquées dans la rafale observée. Le facteur limitant résiduel, le RTT et les retransmissions restent non établis. Aucun chemin direct privé commun n’a été confirmé. Comparatif direct **NOT RUN**.

SSL revient à un état sûr à **13 h 20**. Client `Idle`, TAP en APIPA sans DNS ni route VPN, adresses physiques inchangées. Sur SRV2, moteur `Running`, r3 et zéro session. Règles, écouteurs et deux témoins retirés. Aucun nouveau correctif de performance SSL. [Mesures et reçus SSL, commit `0f295620`](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/performance-finale-20261204/RELEVE.md>)

Sur IPsec, les mêmes deux transferts de 256 Mio donnent **377,718 Mbit/s A → B** et **378,742 Mbit/s B → A**, contre 382,876 et 379,027 Mbit/s à la référence. Les deux flux enregistrent chacun 12 retransmissions TCP côté émetteur. Les compteurs de la même CHILD Linux augmentent. Les DPC se concentrent sur le vCPU 0 de DEV2, à **79,04 % puis 83,06 %**, tandis que le vCPU 1 est à 0,00 % puis 0,23 %. Cette observation localise le principal déséquilibre CPU mesuré, sans établir la contention de l’hyperviseur. L’ajustement RSS n’a pas passé sa relecture. Le réglage initial a été vérifié et aucun débit après réglage n’est revendiqué. Aucun chemin direct distinct n’a été utilisé.

IPsec a été désactivé à **13 h 15 min 48 s**. À **13 h 22**, le contrôle indépendant confirme tunnel `inactive`, route possédée et fournisseur dynamique absents, deux refus WFP présents et r3 appliquée. Les réglages RSS initiaux sont confirmés. Les 12 critères acquis sont conservés. [Mesures, CPU et état IPsec, commit `710e678a`](<../../../../Kermaria VPN IPsec/docs/evidence/site-to-site-20261202/DEV2-DIAGNOSTIC-CPU-20261204-1312.md>)

## Créneau du 4 décembre à 20 h 51

**SSL.** Sur les traces acquises, les 56 rejets à l’entrée de la file de la session `2443583383` concernent le retour pair → clone avant TLS et TAP. Les 69 rejets de la file du pont `1` concernent le sens session → LAN avant injection Npcap. Les événements regroupent les cas *file pleine* et *file fermée*. La réception reste incomplète de 3 240 octets lors du contrôle espacé sans saturation journalisée. La cause de cet écart et le débit natif après correction restent à établir. Le candidat DEV regroupe le préfixe et la trame dans une seule écriture logique TLS. La taille des files, le format et les contrôles sont conservés. Les 17 tests de transport passent, avec une fixture CRL externe ignorée. La garde de génération et le build Release passent. Candidat local non signé et essai natif **NOT RUN**. Référence complète maintenue à **21,63 / 0,43 Mbit/s** sur 1 Mio par sens. [Analyse SSL et candidat `d89ac16f`](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/performance-finale-20261204/REPRISE-2051.md>)

**IPsec.** Le diagnostic local confirme la concentration mesurée sur le vCPU 0 de DEV2. Les deux cartes avaient une file RSS affectée à ce même processeur. Les fenêtres encadrent les transferts et ne permettent pas d’attribuer les DPC à un pilote ou au chiffrement. Les fixtures de propriété WFP et de reprise passent. Aucun essai A/B d’un déplacement effectif de l’affinité. Les débits de référence restent **377,718 / 378,742 Mbit/s** sur 256 Mio par sens. Aucun nouveau trafic sur DEV2. [Analyse RSS/WFP `c7f3d4c6`](<../../../../Kermaria VPN IPsec/docs/evidence/site-to-site-20261202/DEV2-RSS-WFP-20261204-2051.md>)

Les deux prévols d’administration WinRM sur SRV-01 ont expiré avant toute session invité. Aucun test natif, déploiement, changement des bancs ni création de ressource de test dans ce créneau. Les derniers états sûrs attestés restent SSL à **13 h 20** et IPsec à **13 h 22**. Le gel de 21 h 15 n’ajoute pas d’attestation distante. **26 PASS sur 27** conservés, ON graphique toujours **NOT RUN**. Aucun gain de débit qualifié.


## Comparatif SSL DEV du 5 décembre 2026

Les quatre passages TCP sur le même trajet privé ont livré **1 Mio par sens**, avec contrôle SHA-256 à la réception. La référence donne **36,78 puis 46,91 Mbit/s** vers le pair et **0,51 puis 0,50 Mbit/s** vers le clone. Le candidat `d89ac16f` donne **30,02 puis 19,04 Mbit/s** vers le pair et **0,49 puis 0,52 Mbit/s** vers le clone. Verdict de gain **FAIL**. Le second passage candidat compte 63 rejets à l’entrée de la file vers le pont. Le compteur regroupe les cas de file pleine et fermée. Le retour reste lent sur les passages sans rejets observés. Cause du débit retour ouverte, trajet direct **NOT RUN**.

Le candidat signé a passé la vérification sous LocalSystem. Après la coupure, la génération suivante a repris le trafic DNS/TCP avec le bail TAP attendu. L’ICMP après cette coupure reste **NOT RUN**. Déconnexion native et restitution confirmées. À **09 h 24 min 10 s**, SRV2 tourne avec le moteur de référence, r3 appliquée et zéro session. Le clone est revenu à `Idle`, TAP déconnecté et sans DNS ni route VPN. Couverture **26/27**, dont **12/12 IPsec** acquis. L’ON graphique reste **NOT RUN**. [Comparatif et reçus natifs SSL, commit `97e3fb1a`](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/performance-finale-20261204/reprise-20261205/RELEVE.md>)


### Comparatif LSO IPv4 du 5 décembre, sur la session graphique

Le ON graphique de 11 h 33 porte le bilan DEV/LAB à **27/27** après reprise du TAP avec conservation du journal. À volume identique de 1 Mio par sens, le débit retour est **0,50 → 18,96 → 0,27 Mbit/s**, selon que le LSO IPv4 de la carte LAN du pair est actif, désactivé temporairement ou restauré. Les octets retransmis au retour sont **788 404 → 132 860 → 806 188** et les épisodes de temporisation TCP **61 → 1 → 67**. L’expérience établit l’effet du LSO sur ce banc. Le point précis de perte demeure indéterminé. Réglage initial restauré. À 11 h 51, SRV2 confirme r3 et zéro session sur le moteur de référence. Le clone est `Idle`, TAP déconnecté et sans DNS VPN. [Reçus de débit et état final, commit `b3122680`](<../../../../Kermaria VPN SSL/docs/evidence/ssl-p0-clone-install-20261202/on-graphique-20261205/RELEVE.md>)
