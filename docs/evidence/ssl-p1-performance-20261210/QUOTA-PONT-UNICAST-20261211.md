# SSL P0 · quota unicast entrant du pont

## Constat et périmètre

Le plafond ordinaire de **1 000 trames par fenêtre d’une seconde** s’applique au port physique. Pour des trames à charge Ethernet de 1 500 octets, il borne la charge soutenue à environ **12 Mbit/s** avant les surcoûts TCP. Il intervient après la capture. L’ancienne contre-épreuve RSC demeure une observation distincte. [Mesures et premier témoin du quota](FRONTIERES-FABRIC-QUOTA.md)

Le port VPN d’un compte Password ou AD, créé depuis un `SubjectBinding`, garde lui aussi le quota ordinaire à l’entrée. Le quota existant de `Binding` est propre au chemin certificat concerné. Le changement de ce lot cible le sens **LAN → client**, mesurable séparément. Les files de session, les MTU et les limites de capture conservent leurs valeurs.

## Correctif et protection

Une politique signée peut configurer `ethernet_segments[].bridge.max_unicast_frames_per_second` de 1 à 65 536, la même borne que pour un binding existant. La propriété est omise par défaut. Le réglage est disponible dans la revue du pont et via `bridge.maxUnicastFramesPerSecond` dans le parcours habituel de préparation, confirmation et application des droits. Dans la demande d’administration, `0` rétablit le quota ordinaire. Une omission conserve la valeur seulement sur le même périmètre physique. Une nouvelle interface ou couverture requiert un choix explicite pour reprendre le quota.

Le budget séparé s’applique uniquement à un unicast dont la destination est réservée par le fabric, permise par VLAN et ACL, et correspond à une session L2 admise à l’instant du dispatch. Le budget ordinaire continue de couvrir la diffusion, le multicast, les destinations inconnues, celles apprises sans réservation et celles sans admission courante. L’anti-usurpation, les contrôles de trame et la vérification à la livraison restent actifs. Aucune modification d’offload, de `caplen` ou de `len`.

L’état du pont expose `ingressRateLimitRejections` en chaîne décimale, à côté de `oversizedCaptureRejections`. Le premier compte le refus réel du fabric par quota. Le second compte le rejet de taille au point de capture. Comparer les deltas sur le même port et la même révision. Un moteur antérieur rejette la propriété signée inconnue. Un retour à cet exécutable exige une politique compatible publiée dans une **nouvelle révision** par le parcours habilité avant la bascule. [Protocole historique](PROTOCOLE.md)

## Vérification hors banc

Le test de dispatch emploie la politique signée et le port physique avec une session L2 de fixture qui draine chaque livraison. Avec un quota 1 200, les 1 200 unicasts sont remis puis la 1 201ᵉ trame refusée. Le quota ordinaire refuse le trafic de groupe ou inconnu à partir de la 1 001ᵉ trame. Une session hors admission, expirée ou L3 ne reçoit pas le budget séparé. Le test du switch exerce en plus la destination seulement apprise, le VLAN refusé, l’ACL retirée et l’appel dépourvu de l’observation d’admission. Le contrôle historique sans opt-in conserve 1 000 trames. Les valeurs 0, au-delà de 65 536 et `null` sont refusées dans le document signé.

- Rust Windows GNU, `cargo test --locked --offline -p kvp-server -p kvp-policy -p kvp-switch --lib` donne 84 + 21 + 12 PASS.
- `cargo test --locked --offline -p kvp-server --test ssl_tls_fabric` donne 11 PASS et l’endurance opt-in ignorée.
- `CommercialBridge.Tests` passe les modifications du quota, le reset, la préservation des droits et les refus. `CommercialAuth.Tests` passe 109 contrôles locaux, dont la précision et la borne des compteurs.
- `node --experimental-transform-types --test src/bridgeOptions.test.mjs` donne 2 PASS, et les vérifications TypeScript et Vite Release passent.
- `cargo check --release --locked --offline -p kvp-server --bin kvp-server-production` et la compilation .NET Release de `Kermaria.ControlApi` passent.

Le rejeu d’intégration de `6a26121c` sur `main` le 11 décembre confirme les 117 tests de bibliothèque Rust, 11 tests d’intégration TLS, les 109 contrôles d’API, les contrôles du pont et le build Web. L’endurance TLS activée séparément sur `6a26121c` a livré **18 001 trames et 12 516 060 octets vérifiés par sens en 90 s**, en boucle locale Windows sur RDC-07. Le rythme est fixé par le harnais. Ce contrôle démontre la continuité bidirectionnelle à cette cadence. La capacité du pont Npcap et le gain de débit du nouveau réglage restent à mesurer sur le trajet physique.

## Mesure native à coordonner sur SRV-25

1. Épingler les binaires installés et le signataire, le profil L2, le port TLS 1.3/TCP, le pont Npcap sur la seule carte LAN désignée et les points de retour. Relire l’état des services SoftEther/RRAS et les offloads aux deux extrémités. Tout changement de ces éléments disqualifie le comparatif. Le LAN de destination et l’outil déjà disponible doivent être attribués. Une écoute ou un port historique seuls ne prouvent pas le passage par le pont.
2. Sur l’unité signée admise, comparer **A1** quota ordinaire, **B** quota unicast explicite puis **A2** retour au quota ordinaire par la même console. Conserver Npcap, carte, MTU, MSS, offloads et droits. Relire chaque fois hash et révision moteur, admission effective, route source TAP et unicité de session. Une référence directe est comparable seulement si elle emprunte un trajet déjà autorisé vers le même pair avec la même charge.
3. Réutiliser l’outil TCP/UDP déjà qualifié. Mesurer chaque sens séparément, une connexion, même durée et même échauffement. Retenir des fenêtres de 60 s au moins pour dépasser le seau d’une seconde. Pour UDP, fixer les débits offerts et la taille commune à A1/B/A2. Conserver les octets et le débit au récepteur, les retransmissions TCP, pertes et gigue UDP, RTT et pertes ICMP au repos puis sous charge, CPU et mémoire du moteur et du client. L’UDP est ici le trafic intérieur du tunnel TLS/TCP.
4. Pour chaque fenêtre, relever les deltas de refus par quota et de captures hors taille, les limites de file lorsqu’elles sont distinguables, et le débit des deux sens. Clore par OFF, restitution réseau, vérification de zéro session et du retour. Un gain observé avec une autre valeur RSC appartient à une autre expérience.

Aucun transfert, déploiement, redémarrage ni nouveau débit n’est attesté sur SRV-25 par ce lot. Le comparatif natif attend l’unité signée et la fenêtre du superviseur.
