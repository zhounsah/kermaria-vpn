# Fixture route-only LAB_ONLY

Politique synthétique signée Ed25519 sur les octets exacts de `policy.json` ; la clé privée éphémère a été détruite et ne figure pas dans le dépôt. `certificate_der` représente des octets fictifs, pas un certificat DER ni une identité mTLS utilisable. Cette fixture vérifie uniquement la composition locale avec des doubles : elle ne constitue ni une politique appliquée par Rust ni une preuve de serveur, de session, de route Windows ou de DNS. La vérification cryptographique est indépendante du parseur Windows, qui repose sur le relais authentifié pour attester la signature.

Le document est un fragment adapté au parseur Windows, sans garantie de conformité au schéma complet Rust. Vérification indépendante (Python avec le paquet cryptography) : `python lab/fixtures/sprint11-2-route-only/test_signature.py`.
