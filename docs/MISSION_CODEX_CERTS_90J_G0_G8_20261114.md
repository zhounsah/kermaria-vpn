# Mission Codex — finaliser l'activation des nouveaux certificats et progresser sur G0-G8
14 novembre 2026 — Kermaria VPN SSL/TLS, branche feat/ssl-tls-primary-20261114.

## État PKI nouvellement confirmé
Deux certificats LAB ont été émis et installés avec clé privée sur leur machine d'origine. Durée 90 jours. Anciens certificats conservés jusqu'au 18/11/2026.
- Client KVP-SPEED8-CLI.lab.home.bzh : requête AD CS 9217, SHA-1 thumbprint A735F6940CD8C3CFC9DDEF2041EDCC5A4D11D7FB, SHA-256 DER 9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED, expiration 12/02/2027 09:26 CET, EKU Client Authentication.
- Contrôleur KVP-MCTRL-LAB.lab.home.bzh : requête 9218, SHA-1 thumbprint 7D1F4B24C6E4DD23EE3B000F1C7DD8186EE58566, SHA-256 DER 2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66, expiration 12/02/2027 09:26 CET, EKU Server Authentication.
- Clés ECDSA P-256 non exportables créées dans les magasins machine ; certreq -accept -machine code 0 pour les deux. Aucune clé privée exportée.
- Les modèles LAB KVPManagedLabDevice111126 et KVPManagedLabServer111126 ont été mis à 90 jours, approbation manuelle conservée. Ils ont été dépubliés après les deux émissions : liste CA 17 modèles, retrait répliqué sur SRV-17/18/19.
- CRL de SRV-22 : base 3 mois, delta 1 mois, publiées et déjà distribuées sur les trois DC et les deux VM ; leur échéance n'a pas besoin d'être modifiée.
- ATTENTION : les nouveaux certificats sont installés mais le service mTLS 5089, la configuration active et le pin SHA-256 du client n'ont pas encore été basculés ni qualifiés. Ne pas annoncer la migration TLS native comme PASS.

## Exécution demandée
1. Lire AGENTS.md, docs/PLAN_EXECUTION_SSL_TLS_20261114.md, docs/ORDRE_MISSION_NUIT_SSL_TLS_20261114.md et docs/CONTROLE_G0_G8_20261114_0845.md.
2. Vérifier l'état Git dans ton worktree, préserver les changements d'autres sessions. Mettre à jour seulement les preuves et la matrice lorsque le statut change.
3. P0 Certificats : vérifier la chaîne AD CS, EKU, SAN, usage des clés sous LocalSystem, CRL et révocation des DEUX nouveaux certificats. Identifier le binding actif du service et le pin SHA-256 du serveur. Préparer une bascule atomique du client et du contrôleur LAB, tester 5089 et/ou TLS 443 avec les nouvelles identités, puis confirmer le vrai certificat présenté et le rejet des anciennes empreintes si la politique le demande. Préserver le retour arrière et ne pas supprimer les anciens certificats tant que le chemin est non qualifié.
4. P0 TLS/TCP 443 : compiler/déployer candidat sur KVP-SPEED8 exclusivement, listener correcte sur 198.18.10.1 (vérifier IP et ports), handshake TLS 1.3, ALPN kermaria/3, mTLS, gestion CRL fail closed, admission réelle par politique valide. Le client 198.18.10.2 n'a pas de port 443 actif selon dernier précontrôle.
5. P0 G2 Windows L3 Wintun et G3 Web/API/agent : config signée autorisée, IP/routes/DNS, ping et transfert TCP/UDP bidirectionnels, révision réellement appliquée et refus des ACL non admises. La politique Rust rev2 est expirée et le client révoqué ; ne pas contrefaire de signature ni contourner le refus rev3. En l'absence d'autorité, documenter BLOCKED_EXTERNAL puis poursuivre les autres travaux.
6. G4 Always On/reconnexion et G5 L2/ACL/hubs : tests de code ciblés puis natifs si possibles. NDIS/WDK/phase 10 restent gelés.
7. G6 proxy HTTP CONNECT et WSS données (distinct du WSS de gestion), puis G7 HA/quorum/fencing et performances, G8 packaging et passerelles distinctes OpenVPN/SSTP selon dépendances.
8. Avancer au maximum : au plus deux sous-agents simultanés avec code disjoint, aucune recompilation globale répétée, tests ciblés, commits utiles, preuve native par gate. Un blocage externe inchangé ne doit pas provoquer une boucle de tokens.
9. Maintenir SRV-24/25, SoftEther, production, réseau physique, CA globale et modèles AD CS hors de portée ; pas de nouvelle publication de modèle ni de clé exportée. Les quatre VM KVP LAB et leurs checkpoints privés sont les seules cibles expérimentales.

## Fin attendue
Rapport concis docs/RESULTATS_G0_G8_SSL_TLS_20261114.md avec commits, preuves, statut précis de G0-G8, nouveaux certificats réellement utilisés ou pas, blocages et prochaine action utile. Pas de PASS E2E sans trafic authentifié à travers le vrai tunnel Windows.
