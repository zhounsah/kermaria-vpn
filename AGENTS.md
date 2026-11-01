# Consignes permanentes pour Codex — Kermaria VPN

> **Reprise Kermaria VPN / phase 10 (novembre 2026) :** avant tout nouveau chantier pilote NDIS, lire [docs/REPRISE_AGENT_PHASE10.md](docs/REPRISE_AGENT_PHASE10.md) et v├®rifier les commits r├®els. Le test PnP/IPC Windows est valid├®, les donn├®es ne le sont pas. Ne pas r├®p├®ter les campagnes sans un nouveau crit├¿re de validation.

- Langue de la documentation, des rapports et des écrans : français. Code / identifiants techniques en anglais idiomatique.
- Objectif : logiciel réseau fiable, testable, observable, sécurisé et maintenable. Priorité à l'exactitude plutôt qu'à la vitesse.
- **Aucune mutation de l'environnement HOME.BZH** (SRV-24/25, UCG-Fiber, VLAN, SoftEther, hyperviseurs, GPO) ; environnement de test uniquement. Demander une approbation explicite et un plan de retour arrière avant tout futur changement réel.
- Configurations de simulation clairement marquées `LAB_ONLY` ; aucune IP de production embarquée en valeur par défaut active.
- Interdit de réimplémenter des primitives cryptographiques ou de concevoir un chiffrement inédit : bibliothèques TLS 1.3 / QUIC auditées, validation des certificats, rotation et révocation.
- Le réseau interne distant n'est **pas** automatiquement « de confiance ». ACL par défaut deny ; associations client/hub signées et contrôlées côté serveur.
- Ne pas confondre un hub virtuel L2 et un routeur L3. Les fonctions de bridge physique doivent être explicitement configurées.
- Ne pas désactiver les protections Windows pour faire fonctionner un pilote. Séparer code prototype et pilote à signer/certifier.
- Pour chaque fonctionnalité : tests (unitaires, intégration), cas dégradés, journaux structurés sans secrets, documentation, état réellement fonctionnel.
- Chaque API administrative doit exiger authentification, contrôle des privilèges côté serveur, anti-rejeu/idempotence et audit.
- Toute action distante à effet sensible nécessite une politique explicite, une autorisation et une trace d'audit ; jamais de shell arbitraire silencieux.
- La couche L2 doit prévenir les boucles, flood et débordements de tables MAC. Au démarrage aucun bridge vers un VLAN de production.
- Architecture HA : ne jamais permettre qu'un même bridge physique soit actif sur deux nœuds sans protocole de contrôle et mécanisme de fencing validés.
- Nom produit : **Kermaria VPN**. Pas de logos Zscaler/SoftEther dans l'application livrée.
- Toute contrainte non prouvée (Windows Server 2025, WDK, Hyper-V, IP publique, port NAT, etc.) doit figurer comme hypothèse/à vérifier.
- Éviter la dépendance à un runtime Docker/Linux en production serveur ; cible serveurs : Windows Server 2025. Docker de laboratoire peut être utilisé pour tests.
- Si aucun compilateur Windows/WDK présent, ne pas prétendre que le pilote a été compilé ni installé ; livrer un plan de build reproductible.
- Démarrer par `backlog/LOTS_CODEX.md`, tenir `docs/ETAT_IMPLEMENTATION.md` à jour et distinguer « compilé », « testé », « prototype » et « non développé ».

- Pour une d├®monstration de lÔÇÖinterface WPF ou Web sans moteur, lire `docs/TEST_INTERFACES_UI_MOCK.md` : les modes `KVPN_UI_MOCK=LAB_ONLY` et `?ui_mock=LAB_ONLY` utilisent des donn├®es fictives et ne constituent pas une validation VPN.
