# Intégration du 12 décembre 2026

**NO-GO production.** Les vérifications sur sources, les MSI contrôlés et les observations sur les installations de recette ont des portées distinctes.

## Source et paquets

Le commit `3fd1b1a77e4524abdf8192bcc6a4fa2381802fa5` réunit Maxwell, Frank `312d43ff`, Guilhem `38100b42` et Robert `b05723a5`. Les deux insertions concurrentes dans l’état du projet et le plan de conformité ont été conservées. Le passage de `main` à ce commit a conservé les octets de quatre fichiers suivis modifiés, le paragraphe local de `PROJECT_STATE.md` et les 17 324 fichiers non suivis, vérifiés par SHA-256 avant et après.

| Paquet x64 de recette interne | SHA-256 | Contrôles de cabinet |
| --- | --- | ---: |
| Serveur 1.0.71 | `F912CC9621F1B5B47B560A30650F01C50BDCCFA4D5BE6A952FBE7A97F51AAB71` | 2 396 associations ID/chemin/SHA-256, manifeste et CMS détaché |
| Client 1.0.23 | `76F808A45DA63600283D754EE698C35E999FAD7A9350D3E9A814A543480B3BC6` | 1 118 associations ID/chemin/SHA-256 et tables Windows Installer |

Les signatures Authenticode et les chaînes de signature du code avec révocation en ligne passent sous le compte opérateur. Les avertissements WIX1059 et WIX1060 concernent la décompilation. La lecture des tables du client confirme l’identité, la mise à niveau, le choix de conservation et l’ordre du rollback. Les MSI ont été recopiés et revérifiés dans les répertoires locaux `Releases/Serveur/1.0.71/Recette-interne` et `Releases/Client/1.0.23/Recette-interne`.

## Contrôles sur la révision intégrée

- Le test Rust d’ajout à chaud WSS et d’admission Password passe sur le moteur commercial, avec révocation et écoute TLS/TCP conservée. Le contrôle TypeScript et la compilation Vite passent. [Moteur et gestion](../frank/WSS-MOTEUR.md) · [Client et CONNECT en boucle locale](../frank/WSS-CLIENT-COMMERCIAL.md)
- Hôte natif, 140 assertions avec DPAPI Windows. Fournisseur WireGuardNT, 14 assertions avec cycle simulé et NSec. Les contrôles client des routes et de la restitution passent. [Raccordement Windows](../guilhem/RACCORDEMENT-WINDOWS.md)
- Les trois modes de test SSTP passent 17 contrôles de profil, 18 de route et 41 de cycle d’appel simulé. Le catalogue commercial attend toujours le fournisseur et l’autorité d’appel SSTP. OpenVPN attend l’autorité de session et le raccordement des droits du produit. [Matrice P1/P2](../guilhem/MATRICE.md)
- Le plafond global d’un bail natif demeure pour les scénarios IPsec et PPP simultanés. L’activation d’une passerelle dédiée, le transit Windows natif et la recette derrière un même NAT restent des scénarios distincts. [Raccordement Windows](../guilhem/RACCORDEMENT-WINDOWS.md)

## Témoin de performance installé

Windows sur le duo privé MSI-FRESH/Speed8. Les serveurs 1.0.68, 1.0.69 et 1.0.70 ont successivement chargé la même politique signée r2. Le client 1.0.22 reste commun. Les mesures au récepteur utilisent iperf3 3.22, TAP 9.27, MTU 1 500, MSS TCP 1 460 et une seconde omise. Les deux invités sont revenus au repos après chaque passage. [Reçus et fenêtres](tls-tap-reference-runs.json)

| Serveur | TCP un flux, B vers A | TCP un flux, A vers B | Endurance |
| --- | ---: | ---: | --- |
| 1.0.68, série complète | 10,24 Mbit/s, médiane de 3 | 10,84 Mbit/s, médiane de 3 | 10,22 / 10,52 Mbit/s sur 60 s |
| 1.0.69, deux séries incomplètes | 5 fenêtres entre 9,85 et 10,19 Mbit/s | 3 fenêtres entre 10,06 et 10,14 Mbit/s | Deux délais dépassés au retour avant endurance |
| 1.0.70, série incomplète | 1 fenêtre à 10,28 Mbit/s | Délai dépassé à la première fenêtre | Aucune fenêtre d’endurance |

La première série multiprofil 1.0.68 a livré quatre fenêtres dans le sens B vers A puis expiré au premier retour TCP. Les deux offres UDP à 2 et 10 Mbit/s ont donné respectivement 0 % et 4,61 % de pertes. La série TCP complète du même candidat a reçu 19 échos sur 20, avec p95 de 21 ms et un écho DF de 1 500 octets au plafond essayé. Les compteurs de retransmission relevés portent sur chaque invité. La matrice ne permet pas de conclure à un gain entre versions. Le pont Npcap, les captures physiques 802.1Q et la comparaison SoftEther sont hors de la portée de ce duo.

[Référence directe sans VPN](DUO-SSL.md) · [Clôture 41395](reprise-41395.json)


## Transports, admission et révocation sur le couple intégré

Le moteur 1.0.71 a repris la publication r2 au même SHA-256. A et B ont mis à niveau le client 1.0.22 vers 1.0.23 en mode conservation, chacun avec le code MSI 0. Le moteur, la gestion et l’hôte SCM correspondent au cabinet signé. Sous Secure Boot et HVCI sur A, le couple a transmis 1 Mio par sens en L2 direct. Le moteur a aussi maintenu deux admissions simultanées, une WSS et une TLS/TCP, pendant le même échange. L’export WSS a vérifié l’écoute configurée et l’empreinte du certificat chargé. Le profil de débit a repris l’adressage statique de la fixture TAP à partir de cet export. [Installations](candidats-installes.json) · [TLS/TCP et WSS direct](candidat-tls-tap.json)

En WSS via HTTP CONNECT, le proxy privé a confirmé une requête vers la cible approuvée, un HTTP 200 et une connexion amont depuis une adresse déjà autorisée. Les deux transferts passent avec leur SHA-256. Le premier essai, dont l’amont employait une adresse absente des pairs autorisés, a fermé le client. Le test HTTP 407 a confirmé zéro amont et zéro connexion TCP directe du client refusé. Le seul pair admis au moment du refus était le témoin TLS/TCP. Les règles et écoutes temporaires de mesure et de proxy ont été retirées. [Reçus CONNECT](candidat-connect.json)

La coupure du lien privé de B a été suivie d’une reconnexion automatique en **8,294 s** après le rétablissement du lien. L’échange bidirectionnel passe de nouveau. La console refuse l’export L3 au compte limité au L2 par HTTP 409 avec profile_access_not_applied. Le retrait ciblé de B a été revu puis publié en r3. Le moteur l’a relu au SHA-256 exact. Le processus moteur est passé de 3880 à 4820 et les deux sessions ont été fermées. Le critère de maintien de la session témoin non révoquée échoue. Les exports de vérification après r3 ont reçu HTTP 400 invalid_administrator_configuration pour les deux comptes. La réadmission après changement de politique reste à qualifier. [Reconnexion et révocation](candidat-revocation.json)

Le passage de débit 1.0.71 a donné 10,15 Mbit/s vers le serveur. Au retour, iperf a reçu 1 460 octets sur 6 983 attendus pour son résultat JSON. Le diagnostic, qui retire uniquement l’option --get-server-output, livre 10,76 Mbit/s à l’aller et dépasse encore le délai au retour. Ces fenêtres restent individuelles. [Premier passage](candidat-tls-tap.json) · [Diagnostic de contrôle](candidat-performance-controle.json)

À 11 h 28 Paris, SRV-25 répond en 1.0.69 avec la même r6, les mêmes états et PID des services suivis, le pont VLAN 61 ouvert et zéro connexion établie sur les ports relevés. Le contrôle SCM avait confirmé que les services exploités sont distincts des deux services ciblés par le MSI. Un retour Hyper-V engagerait toute la VM. La mise à niveau de la préproduction reste conditionnée à un retour limité au produit après validation de la transaction. [Relevé de préservation](srv25-preservation.json)

Le duo est revenu à l’arrêt sur ses parents d’origine et Windows 11 de recette est resté à l’arrêt avec ses trois points. Le plafond observé pendant les tests était de 20 Gio sur 24. La réserve finale est de 12 Gio. Les cinq journaux MSI significatifs ont été conservés à part dans le dossier privé installer-logs-9ae29108706d4cdebce47825a7cdaf03. Leur SHA-256 correspond aux reçus Windows Installer. [Restitution Hyper-V](restitution-lab.json)
