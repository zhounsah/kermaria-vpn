# Exigences fonctionnelles et techniques

Statut : exigences exprimées et cibles de conception ; la présence dans cette liste ne prouve pas l'implémentation.

## Authentification et administration
- Password local : créer, modifier, désactiver un compte et changer le mot de passe sans certificat client dans le profil standard. Stockage sécurisé avec KDF adapté (Argon2id proposé), limitation des tentatives, messages et logs sans secrets.
- Active Directory : identité utilisateur ou autorisation par groupe ; supporter les domaines de confiance, résolution fiable par identifiants stables, vérifier les groupes et les droits effectifs. N'exiger aucun certificat client par défaut.
- RADIUS : configuration du serveur et identité, authentification réelle ; évaluer les protections de transport appropriées. N'exiger aucun certificat client par défaut.
- Certificat individuel : import/enrôlement du certificat public, preuve de possession, validation et révocation. Empreinte calculée, jamais saisie comme étape normale.
- Certificat signé par une CA : vérifier chaîne, identité attendue, usages et statut de révocation selon politique. Certificat + mot de passe comme mode distinct si retenu.
- Ne pas introduire d'accès anonyme par défaut. Distinguer authentification utilisateur, identité du terminal et autorisation réseau.

## Réseau
- Hubs Ethernet virtuels isolés ; L2 (ARP, diffusion, multicast, IPv4/IPv6) et L3 (IPv4/IPv6 selon support validé).
- VLAN access et trunk, ACL et refus par défaut des flux non autorisés ; tester les trames 802.1Q et l'absence de fuite inter-VLAN. Pont physique configuré explicitement, pas de pont automatique.
- Priorité de transport : TLS 1.3 sur TCP 443, traversée proxy/HTTPS/WSS selon compatibilité démontrée ; QUIC/UDP en pause. Valider les écouteurs réels et éviter les collisions avec SSTP. L'administration Web est distincte.
- VPN site-à-site, HA à deux serveurs ; bascule avec changement d'IP acceptable, pas de promesse de maintien des sessions sans test.
- Pilotes : évaluer TAP-Windows6 pour L2 et Wintun pour L3 ; distributions officielles signées non modifiées, licences respectées. KVD2 non obligatoire. Npcap ne fournit pas à lui seul une interface Ethernet virtuelle autonome et sa licence de redistribution doit être examinée.

## Configuration et sécurité
- Enregistrer/appliquer depuis l'interface ; automatiser la traduction en autorisations, publication, vérification et synchronisation avec le moteur. Renouveler avant expiration et alerter sur les échecs.
- Préserver les contrôles de confiance, signatures et anti-rollback si les politiques signées sont conservées. Ne pas confondre signature automatique et suppression de l'indépendance du checkpoint. Si intervention indépendante nécessaire selon le modèle de menace, en faire un processus exceptionnel clairement documenté.
- Révocation et désactivation effectives, y compris comportement des sessions actives explicitement défini ; pas de réactivation de droits révoqués par rollback.
- RBAC de gestion, journalisation, protection des clés, chiffrement, validation du certificat serveur, séparation des privilèges. Aucune dérogation silencieuse.
- MSI serveur/client, installation initiale simple, migration des configurations existantes, réparation/désinstallation et rollback sûr. Ne pas déclarer la compatibilité Windows 11 / Server 2025 avant essais.
