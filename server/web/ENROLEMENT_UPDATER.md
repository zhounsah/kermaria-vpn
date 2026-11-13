# Enrôlement autonome du programme de mise à jour

Le panneau « Enrôlement du programme de mise à jour » utilise la session de la console et les routes `/api/v1/updates/enrollments`. Il transmet une CSR publique ou un certificat public DER encodés en Base64 ; le serveur doit vérifier leur contenu et leurs droits. Aucun état de connexion ou de version n'est déduit de l'enrôlement.

L'API source répond `{ "enrollments": [{ "clientId": "…", "requestId": "…", "status": "pending|approved|revoked" }] }` ; le client refuse les réponses ambiguës. Les mutations acceptent les statuts HTTP 200, 201 ou 204 ; leur résultat est relu dans la liste. L'intégration a été compilée et les routes source testées sur boucle locale avec identité éphémère ; l'écran Web n'est pas encore déployé sur le serveur DEV.

Une même opération, avec les mêmes données et le même motif, conserve son UUID d'idempotence pendant la durée de vie du panneau, y compris après une erreur. Un rechargement de la page perd cette clé ; consulter le journal et l'état serveur avant de reprendre. L'anti-rejeu, l'autorisation, la validation des certificats et l'audit sont contrôlés par l'API. Les tests Web utilisent des réponses simulées ; les tests API utilisent des identités éphémères et ne prouvent ni une CA persistante ni la livraison native.
