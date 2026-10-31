# Contrôle administratif LAB_ONLY — preuve phase 5

Sur le worktree du chantier, le 31 octobre 2026, le navigateur Edge automatisé par Playwright a utilisé la console Vite Windows, l’API ASP.NET Core Windows et le serveur `kvp-server-lab` Linux WSL. Le serveur, lié à `127.0.0.1`, utilisait une politique Ed25519 de laboratoire et des jetons séparés de lecture et de commande. Les certificats et journaux utilisés étaient temporaires. Aucun bridge ou interface physique n’a été créé.

| Étape | Observation |
|---|---|
| Création depuis la console | POST via API : 201 ; notification et hub affichés dans [la capture](web.png). |
| État moteur | Le statut du serveur lui-même indique le hub créé et zéro port. |
| Même clé, même demande | 200, reprise idempotente. |
| Même clé, nom modifié | 409, conflit. |
| Rôle auditeur | 403 ; aucune commande autorisée. |
| Redémarrage moteur | Avant READY, reconstruction depuis le journal : le hub reste présent, sans port. |
| Interface | Bascule français/anglais vérifiée ; aucune erreur console observée. |

Les [résultats structurés](results.json) ne contiennent aucun jeton. Le [script navigateur](../../tester-admin-web.cjs) reproduit le parcours contre des instances déjà lancées avec les variables documentées dans le script et un identifiant de hub neuf. Les tests Rust couvrent aussi une autre organisation, un jeton de lecture pour une commande, l’exclusion d’un deuxième écrivain, un journal tronqué et un journal modifié. Les tests .NET couvrent notamment l’injection d’organisation, un auditeur et l’indisponibilité de la commande. Les fichiers privés du laboratoire ont été supprimés après arrêt des processus.

La preuve utilise le serveur phase 4 avant intégration des autres chantiers de phase 5 : une nouvelle vérification sur les sources finales intégrées demeure nécessaire. Le journal de configuration est chaîné et synchronisé mais non authentifié contre une personne pouvant modifier ou restaurer son fichier. La politique signée garde l’autorité sur les ports et ACL. La suppression de hub, la gestion des ports/ACL et le stockage de contrôle Windows ne sont pas développés.
