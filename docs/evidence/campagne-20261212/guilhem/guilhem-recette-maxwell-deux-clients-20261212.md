# Guilhem — recette à deux clients Windows pour Maxwell

## Statut au 12 décembre 2026

**Non prête à être déclarée réussie.** Le code de la base limite le courtier à un bail global (`HostBindings.cs`, `HostCoordinator.cs`). Le fournisseur L2TP dédié conserve un unique `active`, une seule adresse `RasFirstClientIp` et une identité d'adaptateur unique (`WindowsNativeL2tpHostTransport.cs`). L'ingress ouvre une socket exclusive UDP 1701 connectée au pair ; ses filtres rejettent les autres adresses et ports (`ProtectedIpsecUdp.cs`). Les preuves WFP refusent actuellement plus d'un contexte correspondant aux mêmes adresses (`WindowsL2tpIpsecEvidence.cs`). Les coordonnées locales, les selectors et l'existence de SA ne démontrent pas à elles seules la SA de chaque datagramme livré à PPP. Les jetons du test de coordinateur sont synthétiques.

La première recette possible avec le code actuel est donc une recette de garde : premier bail détenu, second refusé pour capacité, premier bail et son trafic conservés ; puis test de refus UDP 1701 clair dans un banc exclusivement dédié et contrôlé. Ne pas augmenter le plafond, partager artificiellement la socket, ni neutraliser WFP pour obtenir deux états connectés.

## Prérequis avant la recette positive à deux clients

1. Une version intégrée identifiée par commit et empreinte, fournie par le lead, avec allocation et restitution indépendantes des baux, adresses, adaptateurs et permissions. Prouver le comportement à l'échec, à l'expiration et à la reprise.
2. Un mécanisme réellement implémenté et vérifiable qui lie **chaque datagramme reçu** à la bonne association IPsec, y compris si les deux clients partagent l'adresse NAT et que les sélecteurs L2TP se recouvrent. Démontrer que l'émission emprunte aussi la bonne protection. En cas d'association absente, ambiguë ou remplacée, fermer le seul bail concerné et refuser le trafic. Le choix technique et tout changement structurant de modèle de confiance relèvent du propriétaire.
3. Un modèle de socket et de filtres qui admette les deux clients sans qu'un filtre de l'un bloque l'autre, conserve le refus du UDP 1701 clair et permette une restitution strictement ciblée. Prouver absence d'interférence avec site-à-site et les autres fournisseurs avant de relever la capacité.
4. Maxwell identifie explicitement le banc, le serveur, deux clients Windows réels, le NAT commun, les droits et la méthode de retour arrière. Les profils et certificats sont fournis par les mécanismes autorisés ; les secrets restent hors preuves, commandes enregistrées et Git. Aucun service extérieur au banc n'est modifié.

## Scénario positif lorsque les prérequis sont livrés

1. Relever versions et empreintes des binaires, configuration autorisée, inventaires initiaux des profils VICI, SA IKE/CHILD et état du courtier. Vérifier les deux clients derrière la même adresse source NAT. Identifier chaque client par un alias de preuve, sans consigner ses secrets.
2. Ouvrir A puis B ; vérifier deux baux distincts, deux IKE et CHILD correctement liés au bail, les SPI et sélecteurs observés, deux authentifications et négociations PPP/IPCP, ainsi que des adresses client distinctes. Corréler les états réels avec les reçus du moteur ; un état d'interface « connecté » seul ne suffit pas.
3. Émettre simultanément un trafic bidirectionnel identifiable pour A et B vers les seules cibles de recette autorisées ; relever compteurs avant/après et réponses des deux côtés. Vérifier les refus d'ACL, les sources et destinations croisées, et l'impossibilité d'utiliser l'identité ou le jeton de l'autre bail.
4. Révoquer ou fermer A uniquement. Prouver disparition des permissions, de la session PPP, du CHILD et de l'IKE de A et refus de son trafic ; pendant et après cette restitution, prouver continuité bidirectionnelle de B, maintien de ses SA, de son adaptateur et de ses droits. Reconnecter A et inverser les rôles. Tester aussi expiration et tentative de reprise après défaut de nettoyage.
5. Depuis un émetteur contrôlé du banc, envoyer du UDP 1701 clair vers l'écoute concernée, y compris pendant une session protégée. Vérifier côté réception et filtre que le paquet n'est pas livré à PPP et qu'aucune négociation n'est créée. Prouver en parallèle que le trafic IPsec légitime continue. Une simple absence de réponse ne suffit pas à caractériser le refus.
6. Fermer les baux de recette, vérifier les ressources strictement détenues par ceux-ci et comparer l'inventaire final à la baseline. Conserver journaux expurgés, commandes, dates, versions, identifiants de corrélation non secrets et verdicts ; signaler toute divergence sans supprimer d'objets étrangers.

## Limites des tranches disponibles

- `f4121818` : restitution VICI ciblée et contrôles de conservation d'inventaire, testés sur démon simulé. Une modification concurrente de l'inventaire peut produire un échec conservateur ; elle exige une réconciliation.
- `6a587e54` : une ouverture refusée ne ferme plus un bail préexistant ; test du courtier sur fournisseurs simulés.
- Test PPP à deux coordinateurs : isolement des machines à états uniquement, sans lien prouvé avec les datagrammes ou les SA Windows.
