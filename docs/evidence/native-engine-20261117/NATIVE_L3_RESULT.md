# Essai natif L3 du 17 novembre 2026 — qualification partielle

- **PASS — session et interface :** le vrai client 1.0.2 répond `Connected`, transport `tls_tcp`, interface Wintun 19, adresse Preferred 10.254.217.2/30. Le moteur 1.0.18 admet ce certificat en L3, port 2900648088, politique révision 2. Voir les deux instantanés JSON.
- **FAIL — ping Echo :** quatre requêtes de 10.254.217.2 vers 10.254.217.1, aucune réponse. La sonde TTL 1 échoue également. Aucune circulation IP aller-retour n'est qualifiée.
- **PASS — capture réelle :** PktMon a produit des fichiers ETL puis PCAPNG, sans événement perdu. `native-l3-data-20261117.pcapng`, SHA-256 `D331AA00C65DB08A0AEA243645539BF5154F416598E0FBA603A2A1BF87308928`. Son décodage relève 16 enregistrements IPv4/TCP 18443, aucun ICMP décodable ; les doublons de composants ne sont pas des paquets réseau uniques. Le contenu TLS n'a pas été déchiffré, aucune clé exportée.

La cible .1 appartient au routeur virtuel de la politique, pas à un second hôte Windows. Le code actuel de `router.rs` traite ARP, transfert et certaines erreurs ICMP ; il n'implémente pas de réponse Echo à l'adresse propre du routeur. Un vrai pair L3 autorisé est nécessaire pour une recette Echo de bout en bout. Ce constat n'atteste pas que les requêtes ICMP ont atteint ce routeur : la capture ne montre que le transport chiffré.

Windows LAB_B est sorti normalement d'Audit/OOBE, sans généralisation ni changement de protections. Le nom initial KVP-CLIENT-B a été rétabli après le renommage automatique OOBE. Clé cliente et profil conservés. Des premiers essais ont refusé la connexion ou la confirmation de MTU ; un nouvel essai instrumenté a ensuite abouti. Le démarrage à froid et la reconnexion restent donc à stabiliser et qualifier.

Les traces PktMon/ETW sont arrêtées, les deux filtres ajoutés sont retirés, et le service ponctuel de contrôle est retiré. Le client réel et le moteur restent disponibles. L2, circulation L3 aller-retour, révocation/reconnexion, HA et mises à jour ne sont pas clôturés.
