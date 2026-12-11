# WSS de données et HTTP CONNECT · rejeu du 11 décembre

RDC-07, source `40364724`. Le harnais `lab/ssl-tls/wss-interop/run_cross.py` relie le client C# à l’exemple WSS Rust et à un proxy HTTP CONNECT sur des sockets de boucle locale. .NET Release avec avertissements bloquants et build Rust hors ligne passent. Les clés client CNG de fixture sont supprimées après chaque scénario. La chaîne TLS et la révocation en ligne restent actives. L’exemple WSS utilise TCP.

| Scénario | Verdict observé |
| --- | --- |
| `proxy-200` | **PASS.** CONNECT atteint la cible attendue et ouvre le WebSocket. La requête d’admission sans autorisation est ensuite refusée par le serveur. [Reçu](wss-connect-proxy-200-1211.json) |
| `proxy-backpressure` | **PASS.** Quand le proxy suspend le transfert, une écriture du client reste en attente. L’annulation revient en 7 ms lors de cet essai, la socket serveur se ferme et le client refuse une nouvelle écriture. [Reçu](wss-connect-proxy-backpressure-1211.json) |
| `live-revoke-server` | **PASS.** Le client valide la première CRL, observe la CRL signée qui révoque le serveur, refuse le certificat puis ferme la socket. L’ACL du checkpoint local et son retrait sont vérifiés. [Reçu](wss-connect-live-revoke-server-1211.json) |

Verdict de composant. Le banc n’émet aucun droit d’admission et n’installe aucune ancre. La recette complète avec un profil admis, trafic VPN, proxy d’entreprise et mesure d’endurance reste ouverte. Le test de contre-pression ne mesure pas un débit utile.

Un test distinct sur le même moteur Rust et une politique signée de fixture a exercé le WSS direct. Deux clients autorisés livrent chacun une trame Ethernet à l’autre dans le même hub. La trame d’un troisième client sur un autre hub ne parvient pas au destinataire, et le flux autorisé reste utilisable. Ce test n’emprunte pas HTTP CONNECT.
