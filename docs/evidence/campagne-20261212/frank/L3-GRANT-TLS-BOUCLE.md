# Grant KVP4 et transit IPv4 sur TLS local

12 décembre 2026. Vérification additionnelle sur sources après `38d9ead6`, en boucle Windows locale. Le test utilise l’écoute commerciale TLS 1.3, un document signé de fixture, le fabric de production et deux connexions KVP4 réelles. Un signataire de fixture injecté au courtier produit un grant ECDSA P-256. Le test n’appelle pas le magasin de certificats machine.

`cargo test --locked --offline -p kvp-server --lib signed_kvp4_session_routes_ipv4_in_both_directions_on_tls_loopback` donne un succès. Le test observe les refus de l’ancienne demande L3 et de l’émission sans signataire. Sur une tentative distincte, il vérifie la signature et compare nonce, génération, sujet, révision, préfixes et DNS au contrat KVP4. Le routeur résout ses voisins via ARP, relaie les charges IPv4 identifiables dans les deux sens et décrémente le TTL. Le stimulus hors préfixe reste sans livraison sur le pair L2 pendant la fenêtre d’observation locale.

Le test compare les droits DNS signés. Il ne lance pas de résolveur, de Wintun, de TAP ou de client .NET installé. Aucun résultat de débit ni de restitution Windows n’est déduit. Les tests WSS/CONNECT et leurs harnais sont indépendants.
