# Console blanche — correctif de démarrage, 9 novembre 2026

L'utilisateur signale une page vide sur `https://kermaria-srv-25.home.bzh:5090/`. Le serveur renvoie le HTML et son JavaScript avec HTTP 200, Content-Type correct et Cache-Control no-store. La page et le rechargement d'une session Windows authentifiée fonctionnent dans un navigateur Chromium de vérification. La cause exacte dans la session de l'utilisateur n'est pas encore confirmée : la première erreur de sa console a été demandée.

Un défaut de démarrage est toutefois reproduit : lorsque `crypto.randomUUID` n'est pas disponible, l'appel inconditionnel exécuté pendant le rendu initial de App provoque une exception et laisse le body vide. Ce scénario a été injecté uniquement dans le navigateur de test ; il ne prouve pas que cette condition existe dans le navigateur de l'utilisateur.

Le correctif retire cette génération de clé du premier rendu. La clé d'enrôlement est désormais créée au moment de l'action, dans le chemin d'erreur contrôlé, et reste conservée pour une reprise identique. Aucun identifiant de remplacement, générateur faible ou contournement TLS n'a été introduit.

Une frontière d'erreur React affiche un message et un code de diagnostic au lieu de vider l'interface en cas d'erreur de rendu. Le HTML initial contient aussi une indication de chargement, une aide en cas de scripts bloqués et un message noscript. Une erreur de ressources ne laisse donc plus un document initial entièrement vide.

Les assets et l'index ont été publiés sur le module API 0.6.3 existant de SRV-25. Les assets ont été copiés avant le remplacement atomique de l'index. Aucun service n'a été redémarré, aucun paramètre moteur, règle réseau ou certificat n'a été modifié. L'index précédent est conservé dans le staging protégé serveur. Une première publication atomique a rencontré un problème de marshalling du chemin de sauvegarde nul sous Windows PowerShell ; la reprise a utilisé un chemin de sauvegarde explicite, sans remplacement de configuration ni arrêt de service.

Vérifications : 49 tests Web et build réussis ; scénario navigateur sans randomUUID désormais non vide et sans exception ; connexion Windows puis rechargement authentifié avec Moteur disponible ; scripts volontairement bloqués laissant le message INTERFACE_LOADING visible. Les diagnostics de sécurité n'indiquent pas de désactiver une protection ou d'ignorer un certificat.

Preuves sous `BuildRuns\rc2-integration-20261107\engine-admin-20261109` : `blank-fix-deployment.json`, `blank-fixed-missing-uuid.png`, `blank-fixed-authenticated.png`, `blank-web-tests.log`, `blank-web-build.log`. La confirmation de l'affichage dans la session utilisateur reste attendue.
