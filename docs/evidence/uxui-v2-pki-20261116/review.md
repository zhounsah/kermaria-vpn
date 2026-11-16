[P1] Préserver la lisibilité de l’historique lors d’un retour à la version précédente — shared/Kermaria.Configuration/ProductConfiguration.cs:8

Les nouveaux champs optionnels sont sérialisisés même à `null`. À la première sauvegarde après mise à niveau, `ConfigurationStore.Commit` réécrit toutes les révisions historiques avec ces champs ; l’ancienne version du store utilise `UnmappedMemberHandling.Disallow` et ne peut donc plus lire cet historique, même si aucun nom n’a été renseigné. Un retour aux anciens binaires rend alors la configuration indisponible. Prévoir une migration et un retour arrière compatibles, avec conservation/restauration d’un historique lisible, et couvrir aussi les anciennes révisions réécrites.

[P1] Fournir un véritable catalogue pour ajouter un module — server/web/src/ConfigurationEditor.tsx:48

L’ajout exige un module présent dans `availableModules` mais absent du brouillon. Or `CommercialApp` alimente cette liste par `GET /api/v1/modules`, qui ne renvoie que `store.Read().Modules`, c’est-à-dire les modules déjà déclarés. Après une installation vierge, la liste est vide et le bouton Ajouter reste toujours désactivé ; pour une configuration inchangée, chaque entrée est déjà présente et le résultat est identique. L’éditeur graphique ne permet donc plus de déclarer un premier module ni d’ajouter une capacité, contrairement à l’éditeur précédent. Utiliser un catalogue réel de manifestes disponibles ou proposer un parcours explicite d’installation fondé sur les capacités existantes.

[P2] Désambiguïser le réseau avant sa suppression — server/web/src/ServerManager.tsx:114

Les noms de réseaux ne sont pas uniques et deux organisations peuvent avoir le même nom. Le sélecteur de suppression n’affiche que `display(hub)` et la confirmation ne contient ni organisation ni identifiant. Deux réseaux homonymes sont donc indiscernables alors que la suppression enregistre immédiatement le brouillon complet : l’administrateur peut supprimer le mauvais objet. Afficher une portée et une référence distinctives dans le sélecteur et la confirmation ; appliquer le même principe aux autres sélecteurs de noms homonymes.

[P2] Conserver l’édition graphique des paramètres simples — server/web/src/ConfigurationEditor.tsx:28

Le remplacement de l’ancien éditeur clé/valeur par une zone JSON supprime l’ajout, la modification et la suppression guidés des paramètres ainsi que le choix des types. Les options DHCP, paramètres de modules et fournisseurs exigent désormais de rédiger du JSON même pour une simple valeur ; les formulaires courants ont perdu une capacité utilisable sans mode expert. Restaurer les contrôles structurés et garder le JSON pour les valeurs avancées.

[P2] Permettre la modification des anciens réseaux sans leur imposer un nouveau nom — server/web/src/ConfigurationEditor.tsx:12

Les hubs historiques ne possèdent pas de champ `name` et le contrat l’accepte à `null`, mais le nouveau champ du formulaire est obligatoire même lors de l’édition. Modifier uniquement la couche ou l’organisation d’un hub existant est donc impossible sans lui attribuer aussi un nom, ce qui force une modification métier sans rapport avec l’action demandée. Préremplir une représentation compatible sans l’enregistrer implicitement, ou autoriser l’absence de nom pour les objets existants.

Appréciation : revue statique du diff demandé et des contrats/appels associés sur le main partagé, incluant `ObservedConnections.tsx` après son arrivée et son raccordement. Les fichiers peuvent encore évoluer pendant l’intégration du parent. Aucun test, build, commit ou déploiement exécuté conformément à la demande ; les constats ci-dessus reposent sur les chemins de code, sans preuve d’exécution native ou navigateur.
