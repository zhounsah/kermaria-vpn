# Phase 10D — lot C, corrélation préparatoire

Base `a8c37e56e34f97c5a79ac37871fe1406151eb706`, worktree `codex/p10d-after-a8c-c`. Création d'un évaluateur hors VM et de son contrat dans `scripts/phase10d-correlation`. Il présente huit étapes, des références de journaux et les identités locales ; il signale les omissions et incohérences. Il rend toujours `NON PROUVÉ`, car les données fournies ne sont pas authentifiées par le programme. L'exemple incomplet est explicitement synthétique.

Tests locaux Python : cinq tests unitaires, code 0 : fixture complète synthétique, fixture complète déclarée réelle, omissions multiples, divergences d'identité et d'empreinte, doublon, mauvais rôle, horodatage invalide et ordre local incorrect. La commande sur l'exemple retourne 2 attendu et liste les sept étapes non fournies. `git diff --check` est contrôlé avant commit.

Aucun code QUIC, TLS, Ed25519 ou admission n'a été modifié. Aucun accès VM, trafic NDIS, autotest SCM ou nouvelle preuve réseau n'a été exécuté. Le rapprochement des sessions côté source, relais et pair, l'epoch absent de la trace serveur et les observations Windows/NDIS effectives restent à établir à partir de pièces indépendantes. La phase 10D reste ouverte.
