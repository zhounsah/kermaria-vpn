# Fixtures PKI publiques — Core V0.1 LAB_ONLY

Cet outil construit en mémoire une autorité EC P-256, un certificat serveur et deux certificats clients valides une heure, ainsi qu'une politique v2 Ed25519 signée avec deux ports et deux ACL directionnelles. Il écrit un seul manifeste JSON contenant uniquement les certificats DER, les octets exacts de politique, la signature et la clé publique de signature, encodés en base64 avec leurs empreintes SHA-256. Les clés privées ne sont pas sérialisées ; elles disparaissent à la fin du processus. Chaque exécution crée de nouvelles clés, numéros de série et dates : la procédure est reproductible, les octets ne sont pas déterministes.

Prérequis : Python 3 avec `cryptography` (testé localement avec 50.0.2). Depuis la racine du worktree, choisir un chemin de sortie inexistant dont le parent existe :

```powershell
python lab/core-v0.1/pki/core_pki.py generate --scope LAB_ONLY --organization org-lab --hub hub-lab --output "$env:TEMP\kvp-core-fixture.json"
python lab/core-v0.1/pki/core_pki.py verify "$env:TEMP\kvp-core-fixture.json"
python -m unittest discover -s lab/core-v0.1/pki -p "test_*.py" -v
```

Les identifiants acceptent 1 à 64 caractères ASCII alphanumériques, `_` ou `-`. La création refuse un fichier existant. La vérification refuse les clés JSON dupliquées, les objets inattendus, une empreinte ou une signature incorrecte, une chaîne ou un usage invalide, une expiration, et une politique différente du profil de fixture. Elle vérifie aussi les associations exactes entre certificats et ports, organisation, hub, VLAN, MAC et ACL. Aucun réseau, magasin de certificats, VM ou service n'est touché.

Les empreintes et la signature attestent de la cohérence interne ; **le manifeste n'authentifie pas son émetteur** : un tiers peut remplacer l'ensemble et signer avec sa propre clé. Pour établir une origine, obtenir une empreinte de clé de confiance par un canal indépendant et appliquer une procédure d'autorisation distincte. La création d'une fixture ne prouve aucune autorisation d'enrôlement.

Cette fixture est volontairement inutilisable comme identité VPN : les clés privées TLS et celle de signature ne sont pas disponibles après génération. Le runtime peut placer de la mémoire dans un fichier d'échange ou un dump ; l'outil ne garantit pas son effacement sécurisé. Aucun CSR, certificat d'identité persistant, renouvellement, CRL ni signature de politique opérationnelle ne sont fournis. Le serveur consomme une politique JSON v2 exacte, une signature Ed25519 brute et une clé publique brute, ainsi que des certificats DER et une clé serveur PKCS#8 DER ; voir `crates/kvp-server/README.md`. La compatibilité de ces fixtures avec le validateur Rust n'a pas été exécutée. Le générateur historique `lab/linux/generer-identites-lab.py` écrit des clés de laboratoire sur disque ; ses garanties de stockage dépendent de la plateforme. Une voie autorisée de CSR et de provisionnement avec clés protégées reste à intégrer et qualifier, ainsi que le journal anti-rejeu Windows et la révocation de sessions. Aucun GO LAB pour le VPN ne découle de cet outil.
