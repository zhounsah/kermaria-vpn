# Contrat d'administration & UI

## Direction visuelle
Les maquettes `assets/` validées servent de **référence graphique**, pas de vérité sur les adresses IP, compteurs ou disponibilités. Design Windows 11, bleu profond et blanc, sidebar, cartes de connexion, tables, icônes, état toujours explicite, zone de notification et réglages accessibles. Pas de reprise des logos Zscaler/SoftEther.

## Sections client
Accueil (état, broker, hub, latence, trafic) ; Connexions/profils ; Détail profil ; Réseau (adaptateurs, IP, DNS, routes) ; Journaux et diagnostics ; Paramètres (Always On, confiance, Tailscale, mises à jour) ; Administration locale (seulement selon droits).

## Sections Web
Dashboard cluster et sessions ; Serveurs et HA ; Hubs (L2, VLAN bridge, ACL, L3) ; Clients/appareils ; Identités/certificats ; Politiques ; Journal/audit ; Paramètres/maintenance. Vue Web de mêmes objets, cohérente avec API locale.

## Source unique de vérité
- Config côté serveur avec version monotone et signatures ; événements asynchrones vers agents/clients.
- UI locale peut modifier les paramètres personnels autorisés. Actions globales passent par l'API centralisée ; aucun bypass simplement parce que l'utilisateur est admin Windows.
- En offline : fonctions de diagnostic locales non sensibles ; politiques expirées deviennent restrictives ; accès d'urgence fortement limité et traçable.

## API versionnée proposée (OpenAPI)
`GET /api/v1/health`, `/api/v1/cluster`, `/api/v1/nodes`, `/api/v1/hubs`, `/api/v1/hubs/{id}`, `/api/v1/bridges`, `/api/v1/clients`, `/api/v1/adapters`, `/api/v1/sessions`, `/api/v1/logs`, `/api/v1/policies` ; commandes `POST .../actions/...` avec autorisation, motif et idempotency-key. Aucun `POST /exec` arbitraire.

## RBAC
Superadmin, admin de hub, support, opérateur, utilisateur, auditeur. Toutes les actions filtrées par environnement, rôle et attributs de l'appareil. Journal d'audit immuable logique (append-only) pour modifications et actions distantes.

## Pré-requis UI
i18n native français/anglais dès les premières interfaces livrables, navigation clavier, lecture des états de chargement/erreur, aucune donnée de démonstration présentée comme état réel lorsque backends ne sont pas connectés ; mode démo explicitement marqué. Codes d'erreur stables dans l'API, messages traduits dans les interfaces.
