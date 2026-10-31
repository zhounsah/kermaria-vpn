# Contrat proposé — migration explicite d’un hub administratif vers une politique signée

Statut : **conception LAB_ONLY, non implémentée**. Cette opération ne doit pas être exposée comme disponible dans l’API ou la console. Le journal de contrôle v1 et le journal de révisions existants ne constituent pas à eux seuls une transaction atomique commune. La suppression ordinaire d’un hub administratif n’est pas une migration ; elle peut entraîner une interruption. Aucun accès HOME.BZH n’est autorisé par ce document.

## Intention et périmètre

Une demande vise exactement une organisation et un hub administratif vide ; elle inclut un identifiant d’opération UUID, une clé d’idempotence, l’identité et le rôle vérifiés côté serveur, un motif auditable sans secret, la révision actuellement appliquée et son empreinte, la révision cible strictement supérieure, l’empreinte SHA-256 des octets exacts du document cible, celle de sa signature et l’identité de la clé de signature. L’autorité de signature est distincte de l’autorité administrative ; aucune signature n’est fabriquée par le serveur administratif. Le document cible immuable doit être signé Ed25519 et validé par la même chaîne que toute politique, notamment durée, organisation, révision, révocation et cohérence des ports/ACL. Le hub cible doit être présent dans les associations signées de cette organisation. Aucun bridge physique ne résulte de cette opération.

Avant : hub administratif vide, absent de la politique appliquée ; politique courante identifiée et journal de contrôle sain. Après : hub issu exclusivement de la politique vérifiée, ports et ACL exclusivement issus de celle-ci, hub administratif retiré, audit complet ; la politique remplace l’ensemble de la configuration signée et peut donc modifier ou fermer d’autres sessions selon les règles existantes. L’interface doit montrer cet impact global avant confirmation. Refuser une cible inter-organisation, un hub absent ou non vide, une révision concurrente, une empreinte différente, une signature non reconnue ou une politique expirée. Les ACL restent deny par défaut.

## Transaction à implémenter

1. Sous verrou moteur commun à la politique et aux commandes, réauthentifier et autoriser l’acteur ; vérifier l’organisation, les préconditions et les deux journaux. La même clé et la même intention renvoient le résultat mémorisé ; toute réutilisation de clé avec un octet de demande différent est un conflit. Les essais refusés sont audités sans jeton, certificat privé ni motif en clair.
2. Vérifier signature et politique cible sans encore enregistrer la révision. Préconstruire fabric et routeur complets en excluant **uniquement** le hub administratif ciblé. Aucune mutation ni fermeture de session à cette étape.
3. Écrire et synchroniser durablement un document d’intention transactionnel contenant les champs ci-dessus, l’état avant, et une copie immuable ou une référence locale durable aux octets signés exacts et à la signature ; synchroniser aussi l’entrée de répertoire. Il doit être protégé en intégrité, borné et verrouillé. Sa restauration simultanée avec tous les journaux reste un risque privilégié nécessitant un ancrage externe. À partir de cette intention, réserver l’organisation et interdire toute autre mutation ou publication jusqu’à résolution ; ne jamais faire confiance à un fichier cible modifiable pour la reprise.
4. Avec le verrou maintenu, enregistrer et synchroniser la révision cible dans le journal anti-rejeu existant, puis enregistrer durablement la transition de propriété du hub administratif. Les enregistrements doivent porter l’identifiant de transaction et l’empreinte exacte, et être vérifiés à la reprise. Le format et la migration du journal v1 doivent rester rétrocompatibles ou échouer fermés ; un simple hash non authentifié ne prouve pas l’intégrité contre un administrateur local privilégié.
5. Appliquer en mémoire la configuration préconstruite, fermer les sessions concernées selon la sémantique actuelle, puis enregistrer et synchroniser le résultat final et son audit. Répondre seulement après durabilité. La réponse répétée avec la même clé retourne ce résultat, y compris après redémarrage, sans nouvelle mutation.

## Reprise et concurrence

| Dernière étape durable | Reprise exigée avant ouverture des endpoints |
| --- | --- |
| Aucune intention | État initial ; aucune migration présumée. |
| Intention seule | Revalider intégralement les octets sauvegardés, signature, organisation, révision, état avant et temps. Reprendre si toutes les préconditions tiennent ; sinon enregistrer un abandon audité sans consommer la révision ni retirer le hub. |
| Révision cible enregistrée, transition de propriété absente | Ne jamais revenir à une révision antérieure. Réconcilier la transaction exactement identifiée depuis les octets conservés, terminer le retrait puis reconstruire ; si la preuve manque, refuser le démarrage et exiger une réparation explicite auditée. |
| Propriété transférée, résultat final absent | Reconstruire uniquement depuis la politique cible vérifiée et le journal ; enregistrer le résultat final, puis accepter les requêtes. |
| Résultat final enregistré | Reconstruire normalement et servir le résultat idempotent. |
| Journal incomplet, divergence d’empreinte, signature invalide ou états incompatibles | Refus fermé : aucun endpoint administratif ni admission de session ; ne pas deviner ni restaurer automatiquement une ancienne révision. |

Si la cible expire pendant la reprise, ne pas admettre de nouvelles sessions sous cette politique ; terminer uniquement les étapes nécessaires à une représentation cohérente des journaux ou rester fermé si cela ne peut être prouvé. Une correction exige une révision supérieure signée, jamais un retour à la politique précédente. Le verrou de processus durable doit empêcher deux instances de reprendre simultanément ; ce mécanisme local n’est pas un protocole HA ni un fencing de bridge.

## Vérifications nécessaires avant activation

Tests unitaires et processus : signature erronée, expiration, révision ancienne ou égale avec contenu différent, identité et organisation étrangères, hub absent/non vide, ports/ACL incohérents, refus et succès audités, rejeu identique et conflit d’idempotence ; concurrence entre deux migrations et entre migration et création/suppression ; arrêt forcé après chaque synchronisation et avant/après application, redémarrages répétés, disque plein, fichiers tronqués ou altérés, absence des octets signés et expiration pendant reprise. Vérifier qu’aucun refus ne consomme la révision, qu’une révision déjà durable ne recule jamais et qu’aucune session n’est admise avant réconciliation. Ajouter un parcours réel navigateur → API → moteur avec captures expurgées, ainsi que des tests multi-organisations et d’autorisation. Ces preuves et la transaction restent **non réalisées**.

## Validation actuellement réalisée

Le validateur de politiques signées refuse désormais les ACL L2 dupliquées et celles reliant deux ports access de VLAN distincts, en plus des contrôles existants d’organisation et d’existence des ports. Cette validation concerne également les ports routeur déclarés. Elle rend invalides des documents auparavant acceptés mais sans effet utile sur le transfert L2 ; les corriger et signer une nouvelle révision avant déploiement. Un test processus LAB_ONLY soumet ces erreurs, puis accepte la même révision corrigée après les refus et redémarre le service. Cette preuve n’implémente ni ne valide la migration décrite ci-dessus.
