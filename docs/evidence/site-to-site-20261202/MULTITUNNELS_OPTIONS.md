# Site-à-site Windows : choix de topologie multi-tunnels

Le runtime empaqueté maintient actuellement une instance, un pair, une intention et un journal VICI. Dans `WindowsIkeIngressFence.cs`, chaque garde bloque les sources autres que son pair. Deux gardes associées à des pairs différents sur la même écoute se bloqueraient mutuellement ; ajouter des profils VICI seuls ne suffit pas à réaliser plusieurs tunnels.

Deux solutions demandent une décision du propriétaire avant modification de topologie :

1. **Démon partagé, ensemble explicite de pairs autorisés** : une garde WFP traite l'ensemble des pairs sur la même écoute ; les modifications d'ensemble, chargements VICI, intentions et journaux doivent être transactionnels et récupérables par tunnel. Avantage : une écoute commune peut conserver les ports IKE standards. Coût : modifier la garde, définir l'ordre exact d'ajout et de retrait ainsi que le rollback sans fenêtre trop permissive, migrer les intentions et qualifier redémarrage, collision et coexistence.
2. **Démon et garde par pair, écoute distincte** : chaque garde conserve son contrat à un pair ; chaque démon utilise une adresse ou des ports locaux distincts. Avantage : isolation par instance et garde actuelle réutilisable en principe. Coût : gestion de plusieurs démons et fournisseurs WFP, ressources, collision d'écoute et reprise ; incompatibilité possible lorsque le pair exige une écoute sur les ports standards d'une même adresse. Cette compatibilité et le NAT-T restent à qualifier.

Les deux options préservent refus par défaut, secrets, état historique et réconciliation ciblée sans `--clear`. Aucune ne constitue une solution qualifiée. Pas de changement de production ni de Livebox ; toute recette doit utiliser le banc isolé.

## Décision existante confirmée le 2 décembre

L'arbitrage ci-dessus est remplacé par la décision `VALIDÉ` du 30 novembre dans `docs/context/DECISIONS.md:22` : site-à-site et accès distant relèvent du démon géré Kermaria, avec partage des écoutes UDP 500/4500. `docs/context/NATIVE_GATEWAY_REPLACEMENT.md:137` demande la réconciliation ciblée sur cette instance. La cible de développement est donc l'option 1, avec ensemble explicite de pairs et refus par défaut ; l'option 2 ne représente pas la topologie cible. Les ports locaux configurables servent à la qualification LAB. La compatibilité effective du fournisseur unique reste à prouver nativement.

## Fournisseur IPsec unique : question technique restante

L'instance partagée approuvée ne tranche pas encore le fournisseur de traitement IPsec. Le site-à-site empaqueté utilise aujourd'hui `kernel-wfp` ; l'accès distant géré utilise `kernel-libipsec` et Wintun. L'interface strongSwan examinée n'accepte qu'un fournisseur IPsec à la fois. Charger les deux profils sur un même socket ne prouve donc pas le traitement, l'isolation ou l'installation effective des SA.

- **Étendre `kernel-libipsec`/Wintun** au site-à-site : généraliser le bail unique client `/32` à plusieurs propriétaires et paires de préfixes, routes, admission WFP, SPI/générations et reprises. Cela réutilise le chemin géré mais modifie profondément le routage et les contrôles d'accès existants.
- **Créer un fournisseur composite unique** devant `kernel-wfp` et `kernel-libipsec` : conserver les deux chemins de données, avec une attribution vérifiable de chaque SA, politique, rekey et événement. Coût principal : un répartiteur et un journal de propriété critiques, avec refus des collisions ou contextes insuffisants. Certaines opérations comme `get_spi` ne fournissent pas directement de `reqid`, ce qui rend insuffisant un simple aiguillage par identifiant de requête.

Dans les deux cas, maintenir la garde IKE de tous les pairs explicitement autorisés, y compris les clients distants admis, préserver les baux et leur révocation et démontrer trafic et refus simultanés. Les coûts sont exprimés en composants et garanties à développer, sans estimation de durée inventée. Aucune option n'a été activée et aucune compatibilité du fournisseur unique n'est démontrée.

## Périmètre du 2 décembre : accès distant IPsec suspendu

Le propriétaire précise que la mission en cours réouvre IKEv1/v2 site-à-site Windows avec WFP et VICI, ainsi que sa coexistence avec SSL/TLS ; elle ne rouvre pas la qualification des accès distants IKEv2/libipsec suspendus. Le choix de fournisseur pour ces accès distants n'est donc pas un prérequis aux scénarios site-à-site de cette mission. Le développement poursuit plusieurs tunnels site-à-site sur un seul démon `kernel-wfp` géré, avec garde multi-pairs explicite et réconciliation ciblée. La coexistence avec l'accès distant IPsec reste non qualifiée ; la cible d'un démon géré et d'écoutes communes est conservée. L'analyse de fournisseur ci-dessus est conservée comme contexte futur et ne bloque pas la recette site-à-site/SSL.
