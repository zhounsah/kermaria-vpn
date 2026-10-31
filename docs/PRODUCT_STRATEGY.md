# Stratégie produit — Kermaria VPN

**Date : 31 octobre 2026. Statut : orientation de conception, sans déclaration de disponibilité commerciale.**

## Vision

Kermaria VPN est destiné à devenir un logiciel VPN autonome, professionnel et distribuable à l'international. Son moteur de hubs Ethernet L2, son routeur L3, son protocole natif, ses adaptateurs Windows et ses interfaces d'administration appartiennent au produit. HOME.BZH constitue un premier environnement de validation futur, pas un prérequis du logiciel. Le produit doit pouvoir être installé et exploité par une organisation indépendante, sur ses propres machines et sans service cloud imposé.

Cette vision conserve le périmètre technique prévu : hubs L2 par défaut, bridges physiques explicites, L3 natif, IKEv2/IPsec standard à développer et prouver séparément, client Windows, administration Web et locale sous mêmes politiques, haute disponibilité avec fencing, Always On, diagnostics et secours Tailscale contrôlé. Les premiers lots restent un laboratoire sans interface physique.

## Exigences commerciales et internationales

- **Installation autonome** : assistant initial de création de l'organisation, de l'identité administrateur, des certificats et des paramètres réseau ; aucun domaine, VLAN ou fournisseur d'identité prérempli pour une entreprise particulière. Déploiement sans Active Directory, UniFi, Hyper-V ni compte cloud obligatoire.
- **Multi-organisations** : identifiants d'organisation stables ; séparation des configurations, identités, certificats, politiques, audits, hubs et sessions. Toute résolution d'objet est qualifiée par l'organisation authentifiée et vérifiée côté serveur. Aucune sélection de hub fournie par le seul client ne vaut autorisation.
- **Internationalisation** : textes des interfaces extraits en ressources ; français et anglais dès les premières interfaces livrables. Codes d'erreur et protocoles stables, messages localisés à la présentation. Fuseaux horaires et formats de date explicites dans API/audit.
- **Éditions** : capacités déclarées par configuration de licence/édition future, sans conditionner la sécurité ou l'isolement des organisations à une édition. Aucun système de facturation ou de licence commerciale n'est développé dans les premiers lots.
- **Distribution et maintenance** : installateurs Windows, mise à jour signée, désinstallation propre, sauvegarde et migration de configuration versionnée, fenêtre de compatibilité client/serveur publiée, journal de versions, procédure de vulnérabilité et avis de sécurité. Chaque cible Windows requiert une validation distincte ; la signature du pilote suit sa propre qualification.
- **Droits de distribution** : inventaire direct et transitif des dépendances, licences, notices, composants binaires et outils de build ; revue juridique avant commercialisation. Le code d'exemple Microsoft ou tout code tiers ne doit pas être incorporé sans examen de licence et d'attribution.

## Indépendance de l'infrastructure de validation

Le code produit ne doit contenir ni domaine HOME.BZH, ni adresse IP, certificat, compte, port ou VLAN de cette infrastructure. Les paramètres d'entreprise sont injectés par configuration validée et séparés des binaires. Les données client et les secrets résident dans des stockages distincts, avec ACL, sauvegardes et politiques de rétention propres à l'organisation. Les exemples, tests et démonstrations utilisent des noms fictifs et portent `LAB_ONLY`.

Les références SRV-24/25 et SoftEther ne concernent que la future recette de migration. Aucune hypothèse sur leur état réel, leur NAT, leur WDK ou leur compatibilité ne devient une valeur active par défaut. Les providers Windows, Hyper-V, AD ou UniFi sont facultatifs ; les interfaces centrales de commutation, transport, autorisation et routage restent indépendantes de ces fournisseurs.

## Conséquences architecturales

1. **Identité de ressource** : `(organization_id, hub_id, port_id)` et équivalents pour sessions, politiques et adaptateurs ; les contrats sont versionnés et refusent versions/champs incompatibles. Les identifiants d'organisation ne sont pas des preuves d'identité : le serveur confronte toute requête au principal authentifié.
2. **Plan de données** : chaque hub possède sa FDB, ses ACL et ses compteurs. Une session TLS authentifiée reçoit une association précise organisation/hub/port, décidée côté serveur. Une trame n'est injectée que dans cette association. Les transports et drivers ne reçoivent pas d'accès implicite aux autres organisations.
3. **Plan de contrôle** : la configuration versionnée possède une source de vérité ; toutes les API administratives appliquent RBAC/ABAC, idempotence, anti-rejeu et audit côté serveur. La panne du Web n'arrête pas le plan de données. Les secrets et certificats ne sont jamais sérialisés en clair dans les journaux ou dans les contrats publics.
4. **Déploiement** : modules remplaçables pour stockage, autorité de certificats, identité, adaptateurs, bridges et cluster. Une installation seule fonctionne ; la HA est optionnelle et tout bridge physique requiert propriétaire unique, quorum et fencing vérifiés.
5. **Compatibilité** : versions distinctes du format de configuration, de l'API d'administration, du protocole de transport et du pilote ; migrations testées et possibilité de retour arrière documentée. Le refus explicite d'une version inconnue est préférable à une interprétation implicite.

## Maintenant et plus tard

| Pendant les lots A–C et D00 | Lots ultérieurs, avant toute commercialisation |
|---|---|
| Contrats versionnés et identifiants d'organisation ; tests d'isolation ; hubs en mémoire ; liaison QUIC mTLS locale ; dépendances figées ; rapport pilote. | Assistant d'installation ; stockage durable et chiffré ; PKI, rotation et révocation ; RBAC et audit persistants ; API/Web et client fr/en ; L3 ; pilotes qualifiés ; bridges physiques ; HA/fencing ; IKEv2 interopérable ; installateurs et mises à jour signées. |

Les lots ultérieurs sont suivis dans le backlog. Une structure de données ou un test de laboratoire n'est pas présenté comme une garantie de sécurité multi-tenant ou un VPN prêt pour la production.

## Risques et vérifications avant distribution

- **Isolation** : tests offensifs inter-organisations sur toutes les API, sessions, FDB, caches, journaux et sauvegardes ; revue indépendante. Les protections L2 actuelles ne suffisent pas à un bridge physique.
- **Pilote Windows** : compatibilité Windows Server 2025/Windows 11, HVCI, Secure Boot, signature Microsoft et qualification HLK restent à prouver ; voir [ADR-002](ADR-002-PILOTE-WINDOWS.md).
- **Crypto et identité** : révocation, rotation, stockage des clés, horloge incorrecte, compromission d'appareil, politique signée, anti-DoS et mise à jour sécurisée ne sont pas implémentés.
- **Interopérabilité et HA** : IKEv2/IPsec, routes retour, DNS, bascule, split-brain et fencing exigent des campagnes dédiées. Aucun résultat de laboratoire actuel ne prouve ces capacités.
- **Licences et droit** : vérifier licences directes/transitives, obligations de notices et de redistribution, marques, export de cryptographie, protection des données et obligations de maintenance/vulnérabilités dans chaque marché visé avec conseil compétent. Le dépôt n'a pas encore fait l'objet d'une revue juridique.
- **Exploitation mondiale** : politique de support, compatibilité OS, observabilité sans données sensibles, sauvegarde/restauration, accessibilité et traduction nécessitent une recette produit.
