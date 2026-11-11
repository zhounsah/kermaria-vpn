# Contrats des adaptateurs administrés

La bibliothèque .NET définit une configuration versionnée par organisation, poste et enrôlement. Le profil machine référence un profil d'accès déjà provisionné et une carte compatible. Plusieurs profils peuvent référencer la même carte. Le contrat historique d'adaptateur v1/v2 et les profils utilisateur existants gardent leurs formats. Un profil local peut être proposé au serveur pour enrôlement explicite dans une étape ultérieure.

## Réception et observation

- `ManagedJson` lit les configurations v1 en JSON UTF-8, noms en `snake_case`, taille maximale de 1 Mio. Les champs inconnus, manquants ou dupliqués sont refusés. La comparaison à révision égale tient compte de l'ordre des listes et ignore la mise en forme du JSON. Le producteur doit retransmettre les listes dans le même ordre.
- Le périmètre attendu vient de l'appelant authentifié. Le validateur vérifie les références et la compatibilité L2/L3. Le mode DHCP L2 reçoit ses paramètres du réseau. Les modes statique L2 et assigné L3 exigent une adresse avec préfixe.
- Une carte garde son identifiant et sa génération pendant son existence logique. Un remplacement d'interface Windows après suppression externe conserve ces deux valeurs et actualise l'observation Windows. Une nouvelle carte a une génération supérieure à la précédente révision centrale. Le futur magasin devra interdire la réutilisation d'identifiants retirés.
- L'observation rapporte la dernière révision appliquée, la révision demandée et son état courant. Une carte présente exige un GUID et un nom Windows effectivement relevés. Une carte manquante ou indisponible ne publie aucune interface ni adresse. Les codes d'erreur sont des identifiants sans détails libres.
- Un ordre de session cible une révision, un profil et une génération de carte. Une déconnexion vise aussi une session exacte. L'agent doit vérifier ces références et l'expiration au moment d'exécuter l'ordre. Le résultat cible l'ordre et la révision d'origine.
- La politique de dérogation contient une durée par défaut, un plafond, des droits et des révisions de vérificateurs. À réception, `NewRevision` doit annuler une dérogation active, tandis que `Duplicate` conserve son échéance. Le stockage des vérificateurs, l'horloge et la consommation du code de secours relèvent d'AG06.

## Rapprochement calculé

`AdapterReconciliation.Plan` prend le dernier état appliqué, la configuration désirée, les observations des cartes détenues par le produit et les réservations de session, y compris celles en cours de connexion. Il produit des déconnexions ciblées avant les suppressions, créations et renommages. L'option explicite de déconnexion est exigée si une carte active ou les paramètres de sa connexion changent. Le calcul refuse un inventaire incomplet, une réservation incohérente et un nom encore porté par une autre carte administrée conservée.

Avant de passer à l'exécution, AG02 doit fournir la politique authentifiée et les délégations. AG03 doit conserver les révisions et résultats de façon durable, verrouiller l'application avec les réservations de session, inventorier les effets partiels après redémarrage et confirmer la propriété de l'interface par son identité exacte. Les fournisseurs AG04 doivent vérifier les collisions avec les interfaces Windows existantes. AG05 doit encore arbitrer les conflits de routes et de DNS.

Le scénario local unique compile et vérifie ces règles sans démarrer le service Windows.

```powershell
dotnet run --project shared/Kermaria.ManagedAdapters.Tests/Kermaria.ManagedAdapters.Tests.csproj --configuration Release
```

## Journal machine

`ManagedMachineJournal` réserve un ordre avant son exécution et conserve son résultat par identifiant. Il refuse un même identifiant avec un contenu divergent, un résultat terminal contradictoire et la réutilisation d'une carte retirée. Après réouverture, un ordre en attente est retourné avec `MayStart=false`. Le futur exécuteur doit vérifier l'état natif avant de publier un résultat pour cet ordre. La dernière révision appliquée reste distincte de la configuration centrale la plus récente si une nouvelle révision arrive pendant une application.

Le journal exige un répertoire local déjà provisionné, des contrôles de chemin et d'ACL fournis par l'appelant et un verrou exclusif. Il remplace le fichier dans le même répertoire après une écriture vidée sur disque. Le scénario utilise un répertoire sous la sortie du projet et des contrôles d'existence. La protection Windows, l'autorisation côté API et le canal d'ordres restent à raccorder.

## Canal de gestion

Le client ouvre une WebSocket WSS sortante vers le chemin de gestion prévu. Il présente un certificat machine et vérifie TLS 1.3, la chaîne et la révocation du certificat serveur, ainsi que son empreinte provisionnée. Le sous-protocole v1 borne et valide les trames JSON, distingue réception de configuration et résultat d'exécution, et vérifie le poste et la révision des réponses. Le journal empêche deux boucles concurrentes pour le même poste.

Le scénario unique échange les trames sur la boucle locale avec un exécuteur simulé. Il contrôle que la répétition d'un ordre déjà terminé ne rappelle pas cet exécuteur. L'authentification TLS n'est pas exercée dans ce scénario. Le chargement d'identité en service Windows et le raccordement au listener machine de l'API restent nécessaires pour ouvrir un canal produit.

L'activation côté API passe par la propriété facultative `machine.managedAdaptersRoot` du fichier de service. Elle doit viser un répertoire local protégé déjà provisionné. Les routes administratives sous `/api/v1/managed-adapters/{client}` sont alors enregistrées. Le serveur réserve un ordre à la fois par poste. L'ordre peut attendre un client hors ligne et une nouvelle révision attend son résultat. Une première livraison périmée au client est enregistrée comme un refus terminal sans effet natif. Si l'agent a déjà réservé l'ordre, l'exécuteur doit reprendre son état et fournir un résultat avant l'ordre suivant.

L'administrateur lie un enrôlement d'adaptateurs à une identité machine déjà approuvée via `PUT .../enrollment/{enrollmentId}`. Le document contient `certificate_request_id` et `expires_at`. `DELETE` sur la même route révoque cet enrôlement. Les commandes sont auditées, liées au poste et identifiées par une clé d'idempotence. Le serveur vérifie à nouveau l'enrôlement et le certificat sur le canal ouvert.

Côté client, l'administrateur local provisionne `%ProgramData%/KermariaVpnL3Active/ManagedAdapters/managed-channel.json` avec `schema` égal à `kermaria-managed-adapters-v1`, `scope` (organisation, poste et GUID d'enrôlement), `endpoint` WSS, `server_certificate_sha256` et `client_certificate_sha256`. Le journal est initialisé explicitement via `Kermaria.Agent.exe --initialize-managed-adapters`. Le service Tunnel canonique tente ensuite la connexion si le fichier existe. Dans cette version, la réception est opérationnelle au niveau du protocole et les commandes natives répondent `native_provider_unavailable`. Le scénario ne valide aucun changement Windows.

## Fournisseur Wintun LAB_ONLY

L'option protégée `lab_guest_smbios_uuid` choisit le fournisseur Wintun pour la VM Hyper-V de laboratoire identifiée. L'agent contrôle la VM avant mutation. Le fournisseur garde la poignée de création pour chaque carte jusqu'à l'arrêt du service, indépendamment des reconnexions du canal. Il vérifie le GUID Windows observé pour le renommage et le retrait. Une disparition après application peut déclencher la recréation de la carte à partir de son identité logique. Toute interface préexistante dont le service ne détient pas la poignée de création reste hors de sa gestion.

La création donne à Wintun un nom interne aléatoire, car son traitement d'une collision peut renommer une interface étrangère. Le fournisseur demande ensuite l'alias choisi par la méthode Windows de renommage sur le GUID exact. Le périmètre est limité aux configurations L3 sans profils ni Always On. Wintun peut charger ou installer son pilote dans la VM selon son état initial. Aucun de ces appels natifs n'a été exécuté dans la validation locale. [Source Wintun 0.14.1](https://raw.githubusercontent.com/WireGuard/wintun/0.14.1/api/adapter.c) · [Méthode Windows de renommage](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapter-rename)

Le fournisseur peut lancer un profil d'accès machine déjà provisionné et protégé. Le réseau accepté est le /30 IPv4 direct du profil, sans routes supplémentaires ni DNS. Une session emprunte la carte Wintun vérifiée par GUID et conserve le propriétaire de la carte. Le serveur reçoit l'identifiant et la phase de session. Pour déconnecter, l'ordre exige l'identifiant observé. Le code de maintenance interdit les nouvelles connexions et attend la fermeture avant d'accuser réception. Le fournisseur LAB_ONLY écarte le contrôleur de connexion historique sur la VM explicitement configurée.

Le lancement Always On prend le dernier profil machine effectivement appliqué. Une déconnexion explicite suspend son redémarrage pour la révision courante et la durée du service. Les échecs transitoires ont un délai de reprise borné. La prise en charge du profil et la coexistence sont compilées. Aucun essai de démarrage avant ouverture de session, de trafic ni de nettoyage Windows n'est revendiqué.

## Dérogation de suspension

Le mot de passe partagé est associé à une révision de parc. Le code aléatoire de secours est émis une seule fois par poste et révision. Si la réponse d'émission est perdue, l'administrateur crée une nouvelle révision. Le canal transporte les vérificateurs, et l'accusé journalise les révisions reçues. Le code ne figure dans aucune réponse de consultation. La console affiche le code émis dans la session administrative HTTPS.

Le journal local valide la durée, l'action, le SID et la révision du vérificateur. La consommation précède la suspension. La limite monotone est liée à la vie du service et un redémarrage met fin à une dérogation en cours. Une nouvelle révision centrale l'annule dans la même écriture que sa réception. La fermeture des sessions et leur restauration restent des effets distincts des accusés de réception et d'annulation.
