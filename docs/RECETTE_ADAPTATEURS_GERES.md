# Recette courte des adaptateurs administrés

## Périmètre et prévol

Le build intègre le canal de gestion, les fournisseurs Wintun LAB_ONLY, la console et le client WPF. Le pilote NDIS L2 reste un livrable distinct. Les preuves historiques ARP/ICMP de DATA_TRIAL restent liées à leur commit et à leur signature de test.

La recette native nécessite une VM Hyper-V de laboratoire explicitement autorisée et son UUID SMBIOS, un relais isolé, un certificat machine approuvé, un serveur de gestion TLS 1.3 et un profil d'accès machine préprovisionné. Préparer le chemin de retrait des seules cartes créées et vérifier que les interfaces physiques, routes et DNS de référence sont relevés. Utiliser des adresses et noms dédiés au laboratoire. L'activation de Wintun peut installer son pilote selon l'état de l'invité.

Le serveur reçoit un répertoire de gestion protégé via `machine.managedAdaptersRoot`. Depuis l'API HTTPS, créer un enrôlement d'adaptateurs lié à la demande de certificat machine approuvée. Dans la VM, déposer le fichier de configuration protégé du service Tunnel avec le périmètre retourné, le point WSS, les deux empreintes SHA-256 et l'UUID SMBIOS prévu. Initialiser le journal avec `Kermaria.Agent.exe --initialize-managed-adapters` avant de démarrer le service dans le cadre de la recette.

## Un scénario de validation

1. Demander une carte L3 et lui affecter un profil d'accès machine. Pour le profil IPv4, utiliser l'adresse /30 attendue. Les routes privées et DNS supplémentaires exigent les droits réseau signés du relais. Publier la révision puis mettre l'application en attente.
2. Vérifier dans la console l'accusé de la VM, le GUID Windows observé et la révision appliquée. Lire la même carte depuis la fenêtre WPF et confirmer qu'aucune autre interface n'a changé.
3. Connecter le profil, contrôler l'admission et l'adresse effective, puis effectuer un seul échange de trafic via le tunnel entre les extrémités de laboratoire. Déconnecter la génération de session observée. Vérifier le retrait des adresses, routes et DNS de session et la présence persistante de la carte.
4. Retirer la carte par une nouvelle révision, puis contrôler la disparition du GUID relevé et la conservation de l'inventaire physique de départ. Recueillir les identifiants d'ordre, les révisions et les états natifs expurgés.

Le scénario n'a pas été exécuté sur une VM. L'unique scénario local livré compile la bibliothèque et exerce la configuration, les ordres, le canal en boucle locale, l'idempotence, les conflits et la dérogation avec des doubles. Il ne qualifie ni les chemins de données Windows ni le redémarrage pré-logon.

## Retrait ciblé

En cas d'échec, arrêter la recette et relever le GUID natif, la révision demandée, la dernière révision appliquée, l'état de l'ordre et le code d'erreur. Utiliser la déconnexion ciblée ou la maintenance du service pour fermer la session avant retrait. Ne pas adopter un GUID ou un alias dont la propriété n'est pas établie. Retirer la configuration de test et révoquer son enrôlement d'adaptateurs par l'API. L'état réseau de départ et les autres cartes restent les références du contrôle après retrait.

Pour exercer le mode Tout Internet IPv4 dans le même scénario, faire autoriser ce mode par la politique du profil, le rattachement du poste et celui du pair de passerelle. Préparer le NAT du laboratoire et des points de contrôle à adresses IPv4 fixes. Avant la connexion, relever la route de l’adresse publique de test, celle du relais et celles des services d’autorisation et de révocation. Choisir Tout Internet IPv4, confirmer que la route du trafic IPv4 public cible la carte Wintun et que les points de contrôle restent sur leur chemin d’origine. À la déconnexion, relire les mêmes routes et constater le retour à l’état initial. Une annonce de session seule ne valide pas la sortie NAT ni le comportement DNS Windows.

### Prérequis de la partie Ethernet du même scénario

Sur la VM explicitement autorisée, préparer le paquet géré distinct, vérifier la signature et le SID effectif du service Tunnel. Relier la carte logique à l’identité PnP observée et vérifier le manifeste machine avant connexion. Pour la mesure de coexistence avec L3, utiliser le profil Ethernet statique sur un sous-réseau distinct. Pour la variante DHCP, préparer le segment isolé avec un serveur DHCP et un périmètre sans option routeur. Vérifier l’origine DHCP et l’adresse préférée, en plus de l’accusé DATA_TRIAL et du trafic. Le service préserve les paramètres IPv4 appartenant à Windows. Aucune de ces étapes natives n’a été exécutée par ce lot.
