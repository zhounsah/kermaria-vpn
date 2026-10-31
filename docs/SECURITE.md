# Exigences de sécurité et modèle de menace

## Principes
- Chiffrement standard (TLS 1.3/QUIC ou composants IKEv2/IPsec conformes) ; **aucun algorithme cryptographique maison**.
- Identité par appareil et par utilisateur ; provisioning contrôlé, certificats X.509, validation et révocation ; pas de secret partagé dans toutes les Golden Images.
- Attribution des droits/hubs côté serveur ; refus par défaut ; séparation forte des tenants/hubs.
- Certificats serveur avec validation stricte, pas de `InsecureSkipVerify` ou équivalent dans le produit.
- Gestion des clés chiffrée au repos, Windows Certificate Store/DPAPI ou coffre adapté ; aucun export en clair dans les journaux.
- Limiter privilèges OS ; agents Windows à services distincts : data plane vs administration ; IPC local protégé par ACL.
- Drivers : paquets signés, test HVCI/Secure Boot, buffers contrôlés, bornage memoire, essais fuzzing.
- Interface Web : TLS, MFA pour administrateurs, RBAC/ABAC server-side, protections CSRF, authentification de service mutuelle, anti-rejeu et audit.

## Menaces à traiter explicitement
- Un client choisit le hub CultureVap en falsifiant un identifiant ; doit être refusé.
- Un client distant injecte du DHCP/RA non autorisé ; filtrage configurable et activé par politique.
- Tempête de broadcast ou boucle L2 à cause d'un pont actif sur deux hôtes ; garde-fous runtime.
- Attaque MAC flapping, VLAN hopping, trame surdimensionnée, fragmentation malveillante.
- Serveur d'administration piraté essayant de diffuser configuration arbitraire ; validation/sig de politique, audit et rôles minimaux.
- Usurpation de réseau Kermaria (SSID identique) ; prouver l'identité d'un service local par certificat/challenge.
- Agent local utilisé par utilisateur non privilégié pour exécuter des commandes système ; IPC ACL, validation et commandes allowlistées.
- Vol de machine / certificat, client révoqué, horloge incorrecte, panne de DNS, expiration certificats, perte de quorum.
- Injections, déni de service UDP/QUIC, fuite de métadonnées via logs.

## Red Team / tests
Parser fuzzed pour Ethernet / VLAN / enveloppes proto / API ; tests de séparation multi-tenant ; tests certificat invalide/expiré/révoqué, session hijack, replay, downgrade, DoS contrôlé, secrets en journaux. Les tests offensifs réseau doivent rester dans labo isolé.

## Gestion distante et Tailscale
Uniquement opérations prédéfinies et autorisées : voir état, tests de diagnostic, redémarrer le service Kermaria, activation Tailscale si déjà installé/provisionné. Shell distant générique ou contournement UAC interdits ; confirmations pour actions pouvant interrompre un poste ; journalisation identitaire.
