# Kermaria VPN — journal de fusion Git vers main

Date : 13 novembre 2026, Europe/Paris. Dépôt cible :
C:\Users\zhounsah\Documents\Dev\Kermaria VPN

## Branches et décisions

- Origine main : 47346a82 ; quatre commits propres à la branche
  d'origine, dont les interfaces UI-MOCK.
- Branche de convergence intégrée par merge à deux parents :
  integration/v08-rc1-20261113, HEAD e9659834.
- Merge de résolution : dce31a8b, dans merge/rc1-into-main-20261113.
  Dix conflits résolus sur une copie avant la mise à jour de main.
- Trois commits de validation sélectionnés par cherry-pick :
  b683a8b9 -> 109a9831 (3/3 cycles PnP, scripts et preuves),
  93ed929a -> d2bb0c53 (iperf3 A/B/A et preuves),
  46846671 -> 2bfccfbc (diagnostic Codex).
- La branche main a été avancée par fast-forward jusqu'au commit
  2bfccfbc. Aucun push distant, déploiement ou pilote installé.

Les composants NDIS en cours de qualification, le signataire Rust
encore bloqué et les branches de prototypes non intégrés ne sont PAS
promus en code produit par cette opération. Leurs validations sont
documentées dans AVANCEMENT_PHASES_20261113.md.

## Résolution des conflits

- Source Web réelle : version RC1 ; branche UI-MOCK explicite maintenue
  sans appel réseau réel lorsque ui_mock=LAB_ONLY.
- Client WPF de démonstration Kermaria.Client : conservé depuis
  l'ancien main, distinct du client réel Kermaria.L3Active.Client.
- Documentation historique : accessible via les commits antérieurs.
- Code Gate RC1 sur le worktree candidat : PASS (Agent, WPF actif,
  Control API, contrats) ; tests Web 61/61 PASS, compilation Web PASS.
  Client WPF de démonstration : build Release PASS.
- Ces gates ne qualifient pas le pilote distribué, le MSI intégré ni
  le VPN de bout en bout sur les mêmes binaires.

## Protection des changements locaux

Un état de sécurité est conservé à :
.codex/merge-validation-20261113/root-premerge-snapshot

- Trois fichiers suivis sauvegardés octet par octet : AGENTS.md,
  backlog/LOTS_CODEX.md, docs/ETAT_IMPLEMENTATION.md.
- Stash de sécurité initial : ba8b34415e3b4f66b2ded2d03ecb0d8a2e05e427.
  Ne pas appliquer aveuglément ce stash sur main, car ses lignes sont
  déjà préservées ou restaurées.
- Vingt-et-un fichiers non suivis en collision ont été déplacés sous
  root-premerge-snapshot/untracked, avec manifeste de SHA-256.
  Sept étaient identiques au contenu fusionné ; quatorze divergent.
  Les quatorze originaux restent conservés et doivent être rapprochés
  fichier par fichier si leurs évolutions sont encore nécessaires.
- Les autres fichiers non suivis, notamment les sorties locales de
  build, n'ont pas été déplacés.
- Les notes de l'utilisateur ajoutées dans backlog/LOTS_CODEX.md et
  docs/ETAT_IMPLEMENTATION.md restent des modifications locales non
  commitées. Les règles locales d'AGENTS.md sont présentes dans main.

Aucun historique Git n'a été réécrit. Ne pas supprimer la sauvegarde
ou le stash avant revue des quatorze divergences.