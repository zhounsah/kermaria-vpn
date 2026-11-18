# Kermaria VPN — développement fonctionnel après le MVP
4 novembre 2026 — Départ : `lab/p10-realdata-trial-01` au commit `ffa62fa`.

## Décision
- 10D : Ethernet QUIC entre deux Windows DATA_TRIAL démontré en LAB_ONLY ; WPF Connecter/Déconnecter et sessions QUAL/C2 simultanées démontrées.
- 10E : **SUSPENDUE**. Maintenir les risques Pause/Restart/Halt, endurance, drainage NBL et signature de production au backlog, sans essais nouveaux pendant les développements.
- Priorité : construire les fonctionnalités P0 prévues dans `docs/SPECIFICATIONS.md`, en réutilisant moteur, client, API et Web existants.
- Aucune modification de HOME.BZH production, CultureVap, SRV-24/25, SoftEther, VLAN physique ou NIC physique.

## Ordre de livraison

| Lot | Priorité | Livrable et critère GO |
|---|---|---|
| F+J01 | **P0, maintenant** | Web Admin gère réellement organisation, hub, port LAB_ONLY et ACL par politique Ed25519 signée, audit/RBAC/idempotence et état moteur effectif ; aucun hub fictif présenté comme réel |
| G+F04 | **P0, maintenant** | Enrôlement d'un client, certificat/identité machine, port et profil provisionnés de façon autorisée ; WPF Connecter fonctionne sans préparation manuelle de SCM/registre |
| E05+G04 | **P0, ensuite** | L3 IPv4 raccordé au VPN, routes/DNS split tunnel en labo isolé, état restauré exactement à la déconnexion, deux subnets et ACL contrôlés |
| D02 | **P0** | Plusieurs miniports Windows par VM jetable, MAC uniques et stables, nommage et affectation de profils, cycle PnP et rollback |
| E02-E04 | **P0** | Bridge L2/VLAN access/trunk sur vSwitch/NIC privés de labo uniquement, ACL signées, pas de boucle ni bridge physique de production |
| G05 | **P1** | Always On avant session, challenge LAN authentifié, reconnexion et serveur secondaire avec backoff, sans états Connected fictifs |
| H | **P0 pour produit final** | Deux serveurs en HA, propriétaire/fencing unique et refus de split-brain, changement d'IP admissible |
| I | **P0 pour produit final** | IKEv2/IPsec standard interopérable avec le client VPN Windows natif ; non annoncé avant preuve réelle |
| J | **P0 avant production** | Assistant auto-hébergé, packaging, mises à jour signées, sécurité et 10E complète avant toute migration SoftEther |

## Sprint immédiat — Web Admin + enrôlement client réels

**Objectif métier** : depuis Web Admin, un administrateur autorisé ajoute un client à un hub L2 de labo avec port et ACL précis, génère ou approuve les objets de confiance nécessaires, publie un profil machine et voit ce client se connecter via WPF. Aucun script manuel de configuration SCM/registre lors de la démonstration finale.

1. Fixer un contrat versionné Rust / API .NET / Windows : Organization, Hub, Port, ClientEnrollment, SignedPolicyRevision, EffectiveSession ; états `requested/signed/applied/connected` distincts. Authentification et tenant toujours imposés côté moteur.
2. Web : gestion réelle de hub/port/ACL sans bypass de la politique Ed25519. La clé privée ne doit pas être exposée à l'API Web ; une proposition administrative doit être approuvée/signée par un composant d'autorité distinct. Contrôle révision monotone, erreur, audit, idempotence, deny-by-default.
3. Agent/client : enrôlement d'un profil machine autorisé (CA, certificat public, binding MAC PnP réel, hub/port), ACL de fichier sûres, jamais PFX ou mot de passe dans Git, UI, HTTP ou logs. WPF n'accorde aucun privilège au client ; le service valide.
4. Afficher l'état **réel** des ports, sessions, profil et métriques ; `unavailable` si données moteur absentes. Réutiliser le disconnect par génération déjà présent. Ne pas créer un second moteur ou fausse API.
5. Tests négatifs : cross-org, port/ACL absents, rôle auditeur 403, policy expirée/fausse, replay, ID de session ancien, requête malformée, moteur indisponible, crash pendant application.
6. Démonstration native LAB_ONLY : Web configure port/profil, deux WPF connectent QUAL/C2, pings miniports dans les deux sens, puis déconnexion avec fermeture et nettoyage prouvés. Sans modification manuelle de variables SCM pendant cette démo.

## Organisation Codex
- L'orchestrateur vérifie HEAD et `AGENTS.md`, gèle d'abord le contrat et le périmètre.
- Sous-agent A : Rust serveur, policy signer intégré par workflow contrôlé et contrôle d'appartenance/ACL, sans clé privée dans le processus Web.
- Sous-agent B : Control API + React Web, RBAC, permissions, audits et formulaires réels.
- Sous-agent C : service Windows + WPF, profil machine, import/enrôlement autorisé et connexion.
- Travailler en worktrees séparés sur fichiers disjoints, attendre passivement les sous-agents ; intégrer, compiler, tester et démontrer avant bilan.
- Ne pas livrer une simple documentation ou mock comme `GO`. Commits de code, preuves natives horodatées, tests et limites séparées.
- Une fonctionnalité native impossible à exécuter reste `NOT TESTED` ; ne pas contourner les contrôles de sécurité.

## Sprints suivants
- L3 IPv4 + split routes/DNS, avec NetworkChangeSet idempotent et rollback sûr.
- D02 multi-adaptateurs + bridge privé LAB_ONLY ; aucun bridge physique sans phase dédiée.
- Always On/reconnexion/HA, puis IKEv2, packaging/distribution.
- La qualification complète 10E reste obligatoire avant production, même si elle est suspendue durant les nouveaux développements.

## Après la recette L2 — Migration du client Windows

**Priorité basse.** Le MSI client refuse l’installation par-dessus une version déjà enregistrée et demande une migration explicite. Le blocage a été signalé de nouveau après le build 1.0.4.

Prévoir une mise à niveau sur place depuis le MSI, avec conservation des profils et de la configuration locale. Vérifier en laboratoire l’installation vierge, la mise à niveau 1.0.3 → 1.0.4, la reconnexion et le retour à la version précédente si la mise à niveau échoue.
