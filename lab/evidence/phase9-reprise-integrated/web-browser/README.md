# Validation navigateur de la console — LAB_ONLY

Essai local sous Google Chrome piloté par Playwright, en fenêtre 1440 × 900, sur `http://127.0.0.1:5173/`. Le plugin Browser n'était pas disponible ; le navigateur Chromium de Playwright était absent et Chrome installé a été utilisé.

L'API ASP.NET est exécutée réellement sur la boucle locale avec des jetons temporaires générés pour l'essai. Son moteur est un **faux serveur HTTP local** fournissant un hub et une session synthétiques. Les captures ont été inspectées : elles ne montrent ni jeton, ni donnée personnelle. Les processus de test ont été arrêtés. Aucune commande de mutation n'a été exécutée.

Après authentification, l'organisation `org-lab`, le rôle et les données synthétiques sont visibles. Pour `auditor`, les boutons d'ajout d'un hub simulé, de création et suppression de hub moteur et de déconnexion de session sont désactivés ; pour `admin`, ils sont actifs. Les captures [auditeur](auditor.png) et [administrateur](admin.png) ainsi que le [résultat structuré](result.json) documentent cet essai.

La page affiche le titre attendu, son contenu et aucun écran d'erreur Vite. Aucune erreur JavaScript n'a été observée. La console présente une erreur générique HTTP 404 de ressource, non attribuée avec certitude ; une requête séparée à `/favicon.ico` renvoie 404. Ce point reste ouvert. Aucun test mobile, mutation, moteur VPN réel ou service SCM n'est couvert par cette preuve.
