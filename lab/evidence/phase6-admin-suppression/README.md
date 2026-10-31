# Suppression administrative intégrée — LAB_ONLY

Le 31 octobre 2026, une campagne locale a utilisé le moteur Linux WSL compilé depuis `6442d73`, une politique Ed25519 v2 éphémère, l'API .NET, Vite et Chrome piloté par Playwright. Tous les écouteurs étaient sur `127.0.0.1` ; aucune interface physique ni infrastructure HOME.BZH n'a été modifiée.

| Vérification | Résultat |
|---|---|
| Console → API → moteur : création d'un hub vide | 201, hub observé |
| Redémarrage du moteur | hub retrouvé depuis le journal |
| Suppression demandée par la console | 200, hub absent du statut moteur |
| Répétition de la même clé | 200 ; contenu modifié : 409 |
| Hub signé `l2` avec deux ports | suppression refusée 409 ; hub toujours présent |
| Auditeur | suppression refusée 403 |
| Nouveau redémarrage du moteur | hub supprimé toujours absent |
| Console | français et anglais, zéro erreur navigateur |

Les [résultats structurés](results.json), la [capture](web.png) et le [script](../../tester-admin-suppression-web.cjs) ne contiennent aucun jeton ou clé privée. Le scénario navigateur s'exécute en deux étapes, `KVPN_PHASE=create` puis `KVPN_PHASE=delete`, avec redémarrage intermédiaire du moteur ; la vérification après suppression nécessite un second redémarrage et une lecture authentifiée du statut. Les trois services ont été arrêtés et la fixture temporaire supprimée après l'essai.

Ce résultat ne démontre pas une installation Windows Server ni une résistance du journal contre la restauration ou la modification par un administrateur privilégié. Le scénario de hub administratif rendu non vide est couvert par test moteur, car aucune commande n'ajoute de port à un tel hub. Le hub signé avec ports est refusé par séparation des autorités.
