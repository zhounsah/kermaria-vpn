# Sprint 12.2 — intégration locale en attente du contrat 12.1

Base : `f25ce75` sur `lab/p10-realdata-trial-01`. Le service SCM pilote existant démarre et surveille désormais un superviseur Always On dans `--service-lab-pilot` ; il l'annule à l'arrêt. Il n'existe aucun nouveau service. **La connexion automatique reste indisponible** : l'adaptateur SCM installé actuellement renvoie une politique absente et ne fournit ni clé de confiance, ni identité, ni commandes de connexion.

Le superviseur et les interfaces locales `IAlwaysOnPlatform` / `IAlwaysOnChallenge` traitent les modes `machine` et `user`, contrôlent l'identité et l'état de la session, et ne demandent une connexion qu'après validation d'une politique et d'un challenge. Le retour d'une demande n'est jamais assimilé à Connected. Les échecs non transitoires bloquent l'instance ; les échecs de transport utilisent le backoff après nettoyage confirmé. Un changement de politique ou d'identité non valable, un challenge refusé ou une quarantaine déclenche le nettoyage des ressources que le superviseur a demandées. Le compteur et les décisions bloquantes sont en mémoire seulement.

## Contrat local provisoire, non interopérable 12.1 sans adaptation

La politique JSON version 1 est vérifiée sur ses octets exacts par ECDSA P-256/SHA-256 .NET, signature P1363. Elle contient mode, identité, profil, URI HTTPS d'endpoint, révision et période de validité. Les champs inconnus, dupliqués, les dates invalides, les révisions sous le plancher fourni et les URI hors format sont refusés. À révision égale, un changement du document est refusé durant la vie du superviseur. La clé SPKI et le plancher de révision sont fournis hors document par l'adaptateur de confiance ; **aucun stockage protégé ni anti-rejeu persistant 12.1 n'est encore raccordé**.

Le challenge provisoire envoie par HTTPS un nonce aléatoire de 32 octets en hexadécimal à `/always-on/v1/challenge`. Il attend une signature P1363 ECDSA P-256/SHA-256 des octets UTF-8 `KERMARIA-ALWAYSON-CHALLENGE-1\n<URI exacte de la politique>\n<nonce>`. TLS utilise la validation système du nom, de la chaîne et de la révocation ; proxy et redirections sont désactivés, durée et réponse bornées. Ce format et l'usage de la même clé pour politique et challenge doivent être validés ou remplacés à l'intégration 12.1 ; aucun serveur compatible n'est supposé exister.

## Intégration et qualification restantes

- Fournir depuis 12.1 la politique, les clés de confiance et le plancher anti-rejeu **persistant**, la rotation/révocation et les règles de confiance, puis adapter le format local au contrat réel. Traiter les changements de clé et de politique pendant une session.
- Implémenter l'identification machine et utilisateur à partir de sources Windows autorisées, y compris ouverture/fermeture de session et arbitrage entre sessions utilisateur.
- Raccorder l'adaptateur au contrôleur pilote existant : prouver que le profil et l'endpoint réellement utilisés correspondent exactement à la politique vérifiée ; sérialiser les commandes IPC et automatiques ; distinguer sessions manuelles et sessions supervisées ; confirmer révocation et réconciliation du journal routes/DNS avant retour au repos. Gérer également une session résiduelle après redémarrage. Le backend NRPT du service pilote est indisponible.
- Qualifier les transitions réelles SCM, changement réseau, challenge TLS, expiration/révocation, arrêt, crash et nettoyage. Les tests actuels emploient des clés éphémères en mémoire et des doubles, y compris le transport HTTP : ils ne prouvent ni TLS réel, ni serveur distant, ni tunnel, ni modification native de routes/DNS.

Aucune VM, aucun secret persistant, aucune CA, aucun pilote et aucun environnement de production n'ont été utilisés.
