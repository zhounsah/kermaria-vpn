# Relevé MSI machine — LAB_ONLY

Le listener machine mTLS existant accepte `POST /machine/v1/updates/inventory` avec `Content-Type: application/json`, une unique clé `Idempotency-Key` UUID canonique minuscule, et ce corps strict (2 048 octets maximum) :

```json
{"productVersion":"0.1.3","productCode":"{D155A59C-A11A-4DEE-8956-18239F84808D}","sequence":1}
```

`productVersion` est la ProductVersion MSI canonique à trois entiers ; `productCode` est un GUID MSI non nul, en accolades et en majuscules. La séquence positive est propre au relevé de chaque machine, indépendante des ordres, et doit augmenter durablement. L'identité d'organisation et de client provient du listener et de l'enrôlement unique du certificat mTLS, jamais du corps. Conserver durablement côté client la séquence et l'événement en attente : un rejeu identique est accepté, une collision ou une ancienne séquence est refusée (409). Un échec d'audit ou de stockage rend 503, y compris si la persistance a déjà eu lieu : le client doit réessayer avec la même clé et le même corps. Un corps invalide rend 400 ; une identité non autorisée rend 403.

`GET /api/v1/updates/inventory` sur le listener administratif exige le droit `observe` et retourne uniquement les derniers relevés de l'organisation, avec `receivedAt` horodaté par le serveur et `source: machine_report`. Une liste vide signifie qu'aucun relevé n'a été reçu. La date indique quand cette déclaration a été reçue : elle ne prouve pas la version présente maintenant, la disponibilité du poste ni l'intégrité de sa mesure. Aucun résultat historique d'installation n'alimente cet inventaire ; aucune durée de fraîcheur n'est supposée.

Le journal local protégé est borné à 10 000 événements et 4 Mio, avec verrou exclusif, remplacement atomique et contrôle de modification en cours d'exécution. La saturation ferme le service d'inventaire ; il n'y a pas d'éviction silencieuse qui affaiblirait l'anti-rejeu. La liaison organisation/client/certificat est persistée et une rotation ambiguë est refusée. La réinitialisation, la rotation de certificat, l'archivage et la restauration cohérente du compteur client exigent une procédure future : ne pas supprimer ou recréer le journal pour contourner un refus. Une restauration ancienne du stockage complet ne peut pas être détectée sans ancrage externe fiable.

Un nouveau stockage de mises à jour initialise aussi l'inventaire. Pour un stockage déjà initialisé, `--initialize-machine-inventory` est une opération locale explicite, service arrêté et configuration LAB_ONLY habituelle chargée ; elle refuse tout fichier d'inventaire déjà présent. Avant initialisation, les endpoints renvoient 503. L'initialisation n'a pas été exécutée sur une VM par ce changement.

Le client Windows n'émet pas encore ce relevé. La chaîne mTLS, la collecte MSI réelle, la révocation, la reprise après panne et le parcours de bout en bout restent à qualifier nativement ; les tests de ce changement utilisent des données et des protections de stockage simulées.
