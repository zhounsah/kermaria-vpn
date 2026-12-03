# Site-à-site IPsec — préparation de mise en service

**Brouillon, non exécutable pour une mise en production au 3 décembre 2026.** Il sert à préparer la future procédure du produit après qualification et décision du propriétaire. Le candidat `1.0.60` est un MSI de laboratoire, signé et vérifié statiquement, mais non installé ; il ne constitue pas un livrable de production. Aucun tunnel IKE/CHILD ni trafic inter-LAN n'a été validé dans ce chantier. Les résultats et limites sont suivis dans [SCENARIOS.md](SCENARIOS.md) et [SUIVI.md](SUIVI.md).

## Avant la fenêtre d'intervention

L'administrateur définit les deux extrémités, leurs réseaux non chevauchants, les sélecteurs, adresses, ports, routes et paramètres IKE/ESP compatibles avec le pair. Il choisit le mode d'authentification disponible et les secrets ou certificats via les mécanismes administrés du produit, sans les intégrer au dépôt ou à la documentation. Les paramètres restent propres à son organisation ; les adresses et identités du banc ne sont pas des valeurs par défaut.

Le responsable de livraison fournit un paquet final dont version, provenance, empreinte, signature, chaîne de confiance et révocation sont vérifiées pour l'environnement de destination. La recette doit inclure le scénario Windows/Linux réel, les refus et les opérations de maintenance, ainsi que la coexistence SSL et les usages réseau concernés. Les certificats, plusieurs tunnels, les accès distants IPsec et leurs éventuelles combinaisons ne sont pas qualifiés par le seul test PSK mono-tunnel.

La configuration existante, les dépendances, l'état des services et des associations, les routes, les règles de filtrage et les points de retour sont inventoriés sans exposer de secrets. L'équipe responsable convient d'une fenêtre, d'une méthode de mesure et d'un retour arrière éprouvé. Une décision distincte du propriétaire est requise avant toute action sur l'environnement de production ; aucun changement de pare-feu, route ou équipement réel n'est autorisé par ce brouillon.

## Installation et mise en configuration futures

Après validation du paquet et autorisation de la fenêtre, l'administrateur installe ou met à niveau le produit selon la procédure MSI et ses prérequis effectivement qualifiés. Il contrôle la version et l'état des services et conserve la preuve de l'opération. Une installation vierge ne doit créer aucun tunnel ou objet réseau métier automatiquement.

Depuis la console ou l'API du produit, il crée la configuration du tunnel, vérifie les sélecteurs et le pair, puis applique l'autorisation signée par le parcours prévu. La publication et l'observation du moteur doivent correspondre à la même organisation, révision et empreinte avant activation. Un refus ou un état moteur inconnu interrompt la procédure ; il ne doit pas être masqué par un état `Connected` supposé.

Les commandes exactes, versions prises en charge, prérequis d'authentification et séquence de publication restent à compléter après recette native. Le candidat actuel ne permet pas de confirmer ces étapes de bout en bout.

## Vérification et retour arrière futurs

Après activation explicitement autorisée, observer les SA IKE et CHILD sur les deux pairs, les sélecteurs, les compteurs et le trafic réel dans les deux sens entre hôtes des LAN. Exécuter les refus prévus, la reconnexion, le renouvellement et la coexistence définis dans la matrice, en conservant date, version et preuves. L'absence de réponse à un ping ne suffit pas à démontrer l'isolation.

En cas d'échec, désactiver le seul tunnel concerné par le parcours qualifié, confirmer le retrait de ses associations et de ses objets sans affecter les autres, puis appliquer le retour arrière testé. Ne jamais réinitialiser ni restaurer un ancien journal anti-rejeu pour forcer une reprise ; une divergence de politique ou un état de sécurité incertain exige la procédure de récupération approuvée et sa preuve. La restauration d'un état multi-tunnels par un ancien moteur mono reste non qualifiée.

Les étapes précises de désinstallation, de restauration et de coexistence sont **à compléter après preuve native**. Un GO de qualification éventuel restera distinct de l'autorisation de déploiement.
