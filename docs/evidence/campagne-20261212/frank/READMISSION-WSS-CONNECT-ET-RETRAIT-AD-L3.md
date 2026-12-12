# Réadmission WSS via CONNECT et retrait AD L3

12 décembre 2026. Vérifications de composant Windows en boucle locale après le gel des binaires. Les sources du produit distribué gardent leur révision de livraison. Les tests de réadmission et de révocation ont également été rejoués avec succès sur main d’après l’orchestrateur.

## WSS via HTTP CONNECT

Le test `a7d6c953` conserve le même moteur Rust. Le proxy coupe le premier tunnel après vérification de trames dans les deux sens. Le client observe la fermeture et le moteur retire l’ancienne génération. Un nouveau CONNECT vers la même cible permet l’admission du même sujet dans une nouvelle génération. Le test vérifie les trames dans les deux sens après réadmission, ainsi que l’identité, la socket et le trafic du témoin TLS/TCP avant, pendant et après la coupure.

La confirmation et trois répétitions, suivies de six régressions ciblées, réussissent. La reprise est déclenchée par le superviseur de test. La reconnexion automatique du service installé garde sa propre recette. Le reçu privé d’origine reste dans le worktree de qualification WSS, sous `.codex/frank-m1-readmission-1797111308262-627337/confirmation/recu.json`.

## AD et Password signé sur TLS

Le test `7f6b9ebe` exerce le moteur TLS/KVP4 avec un SID de fixture, un grant signé et des décisions d’annuaire injectées. Un refus initial arrête le parcours avant l’appel au signataire. Après transit, le retrait du droit ferme la session L3 et le témoin L2 conserve sa génération. Le rétablissement du droit permet une nouvelle admission et un nouveau transfert sur ce témoin. Les deux tests ciblés de transit et de retrait réussissent.

Le test `d470326e` complète la preuve du consommateur avec deux clés approuvées et sept refus couvrant nonce précédent, ancienne clé après bascule, génération, révision, sujet et échéance. La qualification de l’annuaire réel et du magasin machine reste distincte.
