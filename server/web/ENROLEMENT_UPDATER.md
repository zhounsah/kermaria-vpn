# Enrôlement autonome du programme de mise à jour

Le panneau « Enrôlement du programme de mise à jour » utilise la session de la console et les routes `/api/v1/updates/enrollments`. Il transmet une CSR publique ou un certificat public DER encodés en Base64 ; le serveur doit vérifier leur contenu et leurs droits. Aucun état de connexion ou de version n'est déduit de l'enrôlement.

Le contrat fourni ne précise pas le format de réponse de la liste. En attendant sa confirmation, le client attend `{ "enrollments": [{ "clientId": "…", "requestId": "…", "status": "pending|approved|revoked" }] }` et refuse toute réponse ambiguë. Cette forme est une hypothèse d'intégration, pas une preuve de compatibilité avec un serveur. Les mutations acceptent les statuts HTTP 200, 201 ou 204 ; leur résultat est relu dans la liste.

Une même opération, avec les mêmes données et le même motif, conserve son UUID d'idempotence pendant la durée de vie du panneau, y compris après une erreur. Un rechargement de la page perd cette clé ; consulter le journal et l'état serveur avant de reprendre. L'anti-rejeu, l'autorisation, la validation des certificats et l'audit restent à la charge du serveur. Les tests Web utilisent des réponses simulées et ne prouvent pas ces contrôles côté serveur.
