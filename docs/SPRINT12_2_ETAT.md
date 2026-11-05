# Sprint 12.2 — contribution partielle

Base : `f25ce75` sur `lab/p10-realdata-trial-01`. Le sprint n'est **pas terminé** et aucun mode Always On n'est activé.

Le composant `ReconnectBackoff` calcule une attente exponentielle bornée avec jitter cryptographique. Les erreurs de transport ou l'absence de réseau peuvent produire un délai ; un refus d'identité ou de politique, un nettoyage non confirmé ou une cause inconnue bloquent durablement cette instance. Seul un état Connected vérifié peut réinitialiser son compteur, sans lever un blocage. Ce composant n'est pas encore branché au service SCM et ne déclenche aucune connexion.

Le service pilote existant est le point d'intégration prévu. Son contrôleur dispose déjà de l'IPC et de la gestion des sessions ; son gestionnaire réseau réconcilie le journal et effectue le rollback des objets possédés. Les tests de ce gestionnaire utilisent des doubles et ne prouvent aucune opération Windows réelle ; le backend NRPT du service pilote est indisponible.

## Intégration restante

- Obtenir le contrat 12.1 et ses éléments de confiance : format et vérification de la signature, identités, dates, version, anti-rejeu et règles de rotation/révocation des endpoints. Le manifeste LAB_ONLY actuel est approuvé par import administrateur local et ne démontre pas une signature d'endpoints.
- Définir et intégrer le protocole de challenge réseau authentifié, avec liaison à un nonce frais et validation de l'identité du répondant. Un SSID, une réponse DNS ou une simple disponibilité réseau ne suffisent pas.
- Raccorder les modes machine et utilisateur, leurs autorisations, les transitions de session, l'annulation et les nouvelles décisions explicites au contrôleur SCM existant. Préserver la quarantaine et ne jamais assimiler une commande IPC acceptée à Connected.
- Raccorder le backoff au superviseur après définition des erreurs et de la politique signée ; vérifier concurrence, interruption, changement de réseau et choix des endpoints autorisés. Le blocage actuel n'est qu'en mémoire et ne survit pas à la création d'une nouvelle instance ou au redémarrage.
- Qualifier la réconciliation route/DNS de bout en bout après intégration et définir le comportement NRPT indisponible. Tester les cas de refus, rejeu, expiration, perte de connexion, nettoyage ambigu, changement de politique et redémarrage.

Aucun secret, certificat, pilote, VM ou environnement de production n'a été utilisé. Les résultats locaux ne constituent pas une validation de tunnel ou une preuve de modification de routes/DNS.
