# Preuves — intégration Sprint 11.1/11.2, 13 novembre 2026

`LAB_ONLY`. Rapport associé : `docs/SPRINT_11_INTEGRATION_20261113.md`.

| Fichier | Contenu |
| --- | --- |
| `control-reel-port-ajoute.json` | banc de bout en bout, ajout d'un port sur un hub existant |
| `control-reel-premier-port-isole.json` | banc de bout en bout, premier port isolé d'un hub administratif |
| `console-deconnexion-audit.jsonl` | déconnexion administrative demandée depuis la console Web |
| `console-audit-extrait.jsonl` | ouverture de session d'administration, cibles de session, déconnexion |

Les deux fichiers de banc sont la sortie brute de
`lab/test-sprint11-real-control.py`. Chaîne réelle : API .NET, moteur Rust,
signature Ed25519 par un composant séparé, application effective de la
révision, session QUIC mTLS observée puis fermée.

Les extraits d'audit viennent d'une campagne jetable montée par
`lab/sprint11-integration/demo-integration-lab.py`, supprimée après la mesure
avec ses clés. Les identifiants de corrélation permettent de relier intention
et résultat ; aucun secret n'y figure.

**Ce que ces preuves ne montrent pas :** ni parcours WPF, ni service Windows
sous SCM, ni trame sur un miniport NDIS, ni débit. Le plan de données natif
demande le pilote, donc les VM réservées à Codex.
