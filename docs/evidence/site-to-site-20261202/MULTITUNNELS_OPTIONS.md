# Site-à-site Windows : choix de topologie multi-tunnels

Le runtime empaqueté maintient actuellement une instance, un pair, une intention et un journal VICI. Dans `WindowsIkeIngressFence.cs`, chaque garde bloque les sources autres que son pair. Deux gardes associées à des pairs différents sur la même écoute se bloqueraient mutuellement ; ajouter des profils VICI seuls ne suffit pas à réaliser plusieurs tunnels.

Deux solutions demandent une décision du propriétaire avant modification de topologie :

1. **Démon partagé, ensemble explicite de pairs autorisés** : une garde WFP traite l'ensemble des pairs sur la même écoute ; les modifications d'ensemble, chargements VICI, intentions et journaux doivent être transactionnels et récupérables par tunnel. Avantage : une écoute commune peut conserver les ports IKE standards. Coût : modifier la garde, définir l'ordre exact d'ajout et de retrait ainsi que le rollback sans fenêtre trop permissive, migrer les intentions et qualifier redémarrage, collision et coexistence.
2. **Démon et garde par pair, écoute distincte** : chaque garde conserve son contrat à un pair ; chaque démon utilise une adresse ou des ports locaux distincts. Avantage : isolation par instance et garde actuelle réutilisable en principe. Coût : gestion de plusieurs démons et fournisseurs WFP, ressources, collision d'écoute et reprise ; incompatibilité possible lorsque le pair exige une écoute sur les ports standards d'une même adresse. Cette compatibilité et le NAT-T restent à qualifier.

Les deux options préservent refus par défaut, secrets, état historique et réconciliation ciblée sans `--clear`. Aucune ne constitue une solution qualifiée. Pas de changement de production ni de Livebox ; toute recette doit utiliser le banc isolé.

## Décision existante confirmée le 2 décembre

L'arbitrage ci-dessus est remplacé par la décision `VALIDÉ` du 30 novembre dans `docs/context/DECISIONS.md:22` : site-à-site et accès distant relèvent du démon géré Kermaria, avec partage des écoutes UDP 500/4500. `docs/context/NATIVE_GATEWAY_REPLACEMENT.md:137` demande la réconciliation ciblée sur cette instance. La cible de développement est donc l'option 1, avec ensemble explicite de pairs et refus par défaut ; l'option 2 ne représente pas la topologie cible. Les ports locaux configurables servent à la qualification LAB. La compatibilité effective du fournisseur unique reste à prouver nativement.
