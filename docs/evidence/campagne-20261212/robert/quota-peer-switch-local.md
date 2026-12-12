# Quota unicast L2 entre pairs — commutateur autonome

12 décembre 2026, poste Windows local, travail isolé depuis `3ec1969ead7734ea1810b4cce3a9f8e1b28eacdf`. Rust `1.99.1 (58cf8f9c3 2026-10-13)`, cible Windows GNU. Aucun banc, service ou accès à une interface réseau.

La demande du propriétaire vise les limitations de performance. Un quota directionnel signé par paire est une orientation technique de l'orchestrateur, pas un réglage attribué au propriétaire. Il ne crée pas de droit de transit.

Compilation directe avec `rustc --test --edition=2021 crates/kvp-switch/src/lib.rs`, puis exécution de l'exécutable local : avant changement, 14 tests réussis ; après changement, 21 tests réussis. Les deux exécutables ont été compilés depuis ce checkout, respectivement avant et après modification. Aucun module QUIC compilé ou exécuté. Il s'agit de tests en mémoire, pas d'une comparaison signée ni d'un débit natif.

Les nouveaux tests couvrent les limites exactes de deux paires indépendantes et de leurs sens, le plafond ordinaire de 1 000 pour trafic inconnu, diffusion et multicast, les quotas pont indépendants, les ACL et VLAN, les MAC réservées ou apprises et leur vieillissement, le retrait d'un port, le refus de limites invalides et le changement de statut d'admission. La fonction du commutateur utilise l'admission fournie par son appelant uniquement pour le choix du compteur ; la preuve de refus de remise réelle appartient au serveur et reste à faire. La réadmission ne réinitialise pas un compteur encore actif.

Les recherches par trame restent bornées et logarithmiques par le `BTreeMap`, limité à 4 096 couples configurés ; les droits existants et le compteur ordinaire ne sont pas modifiés. Le code est inactif tant qu'aucun appelant ne configure les paires et ne fournit les admissions. Il reste à raccorder et valider le contrat signé, sa configuration administrative, la remise et les générations, puis la comparaison locale signée avant/après. La compatibilité avec un moteur ancien doit être traitée par déploiement du moteur compatible avant publication d'une politique comportant le nouveau champ ; l'ancien désérialiseur refuse les champs inconnus.

## Révision après retour de Robert

Nouvelle exécution locale de la même commande `rustc --test` : **25 tests réussis, zéro échec**. Pour une autorisation `rule`, aucune réservation n'est créée : la FDB doit être fraîche et correspondre à la génération actuelle du destinataire ; une réadmission exige un nouvel apprentissage sous cette génération. Pour un `segment`, les réservations déjà en place restent nécessaires. Les deux MAC doivent correspondre à leurs allowlists signées et les admissions aux générations fournies par le moteur. Le suivi des générations est préalloué lors de la configuration, sans allocation supplémentaire au moment de l'apprentissage.

Les tests ajoutés vérifient le démarrage de fenêtre au premier paquet, `deny` puis `allow` sans résurrection du quota, l'absence de consultation d'admission sans paire et la priorité de l'ancien quota unicast de certificat, dont la coexistence avec un quota de paire sur la même source est refusée. Le contrôle des générations au switch est une interface locale : seule l'intégration serveur peut prouver qu'elles proviennent des sessions effectivement admises et que les trames en file restent bloquées après révocation.
