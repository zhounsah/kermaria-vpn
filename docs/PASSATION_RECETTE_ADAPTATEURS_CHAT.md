# Passation — recette des adaptateurs et administration des postes

Date du point de reprise — 11 novembre 2026.

## Consigne à reprendre dans ChatGPT Chat

> Reprendre uniquement la recette du lot Adaptateurs L2/L3 et administration des postes de Kermaria VPN. Les sources sont dans `C:\Users\zhounsah\Documents\Dev\Kermaria VPN\.codex\worktrees\managed-adapters`, branche `codex/managed-adapters-20261111`. Lire ce document et le rapport principal. Vérifier le HEAD courant et les modifications avant toute action. Ne pas annoncer le lot terminé sur la seule base des builds. L’utilisateur demande un scénario regroupé, sans campagnes répétitives. Aucun secret dans le chat. Aucune modification de production ni désactivation des protections Windows. Les identifiants locaux sont déjà dans le projet avec ACL restreintes et exclusion Git. Les essais et leur exécution sont confiés à cette conversation ; les derniers ajouts de code n’ont pas été compilés ni testés par Codex.

ChatGPT Chat doit disposer d’un accès effectif aux fichiers et aux outils du laboratoire pour exécuter cette recette. Sans cet accès, il peut guider l’opérateur mais ne peut pas prétendre avoir lu le dépôt ou exécuté les vérifications. Ne jamais envoyer les fichiers d’identifiants dans la conversation.

## Références exactes

- Dépôt principal — `C:\Users\zhounsah\Documents\Dev\Kermaria VPN`, branche `main`, dernier HEAD relevé `47346a82`. Les travaux du lot ne sont pas encore intégrés à main.
- Worktree — `.codex\worktrees\managed-adapters` sous ce dépôt.
- `970d53c8` — correction WMI validée pendant le cycle natif Wintun. Les commits suivants ajoutent le formulaire Web et la préparation du canal, sans nouvelle exécution.
- Rapport principal — `docs\RAPPORT_ADAPTATEURS_GERES_20261111.md` dans le dépôt principal.
- Preuves — `docs\PREUVE_NATIVE_ADAPTATEURS_20261111.md` et `docs\PREUVE_WDK_ADAPTATEURS_GERES_20261111.md` dans le worktree.
- Recette native de cycle Wintun — `lab\managed-adapters-native\ManagedAdapters.NativeLab.csproj`.
- Préparation explicite du canal — `windows\client\Prepare-ManagedAdapters-LAB.ps1`. Ce script exige un administrateur, un UUID SMBIOS exact, un certificat machine existant et un nouvel enrôlement. Il refuse un dossier de gestion déjà provisionné. Il ne démarre ni n’installe le service.

## Laboratoire déjà utilisé

- Hôte — `KERMARIA-SRV-01.home.bzh`.
- Client — `KVP-SPEED8-CLIENT-20261110`, UUID Hyper-V `d65dce9c-1f70-4285-b57d-f2cbeb847b72`, SMBIOS `AD8B4D49-9FC3-420A-885F-636D2980675C`.
- Segment — vSwitch privé `KVP-SPEED8`. Vérifier cet isolement avant mutation.
- Accès — importer localement `.codex\reprise-appdata-20261111\credentials\KVPSpeed8Client.cred.xml` puis PowerShell Direct via l’hôte. Ne pas imprimer l’objet ni le mot de passe.
- Checkpoint créé — `PRE-ADAPTATEURS-GERES-20261111`. Ne pas le restaurer automatiquement ; relever d’abord les identités, traces et artefacts.
- Fichiers du premier scénario — `C:\LAB_ONLY\managed-adapters-20261111` dans le client. Ils correspondent au scénario Wintun, pas au dernier formulaire Web.
- Carte initiale — GUID `B2CDAA96-046A-4AE4-A3D9-AA08BDAC2124`, alias `Ethernet 2`. Inventorier à nouveau son état.

## Ce qui est prouvé

Le scénario natif a créé une carte Wintun, l’a renommée sans changer son GUID puis l’a retirée. Les révisions 1, 2 et 3 ont été appliquées. L’interface Hyper-V initiale a été préservée. Cela n’exerce pas le canal mTLS ni le service SCM installé. Le pilote géré NDIS a compilé en Release x64 ; InfVerif et Inf2Cat ont réussi ; son catalogue est non signé. Aucun chargement de cette variante n’est revendiqué.

## Ordre de la recette restante

1. Compiler le HEAD exact du service, de l’API, du Web et du WPF. Noter les empreintes des artefacts déployés et traiter tout échec avant de poursuivre.
2. Préparer une autorité de laboratoire et les identités machine/serveur approuvées. Configurer le serveur de gestion et son répertoire protégé, créer l’enrôlement d’adaptateurs et préparer le canal client. Vérifier l’accès SYSTEM à la clé privée. Ne pas désactiver la révocation ni remplacer mTLS par une boucle non authentifiée.
3. Depuis la console, charger un brouillon, créer une carte L3 et un profil d’accès déjà provisionné, publier puis mettre l’application en attente. Observer séparément réception, révision appliquée, GUID et nom Windows. Changer un nom et une affectation avec déconnexion explicite si nécessaire. Les champs du formulaire ne créent aucune autorisation réseau du relais.
4. Connecter le profil, observer l’admission et un échange bidirectionnel à travers le tunnel. Vérifier routes/DNS et leur retrait, puis le retour au réseau initial. Pour Tout Internet IPv4, préparer les autorisations des deux côtés et un NAT isolé avant de conclure.
5. Utiliser un redémarrage pour vérifier Always On avant connexion Windows, sa continuité après connexion, la restauration de la carte et des affectations. Déconnecter brièvement le canal de gestion pour observer un ordre différé et sa reprise.
6. Exercer la suspension hors ligne et le code de secours, son usage unique, l’expiration et l’annulation par une nouvelle révision. Vérifier la restauration effective ; conserver un état d’échec si elle ne réussit pas.
7. Pour L2, obtenir d’abord un paquet dont la signature est acceptée par la cible. Vérifier SID du service, cycle PnP ciblé, profil enrôlé pour le LUID observé, trafic Ethernet puis DHCP isolé. Ne pas utiliser une signature historique comme preuve pour ce nouveau binaire.
8. Collecter les traces expurgées et les GUID, fermer les seules sessions du lot, vérifier les interfaces de référence puis nettoyer les artefacts temporaires identifiés. Conserver les sources, preuves utiles et le dernier MSI vérifié. Ne pas supprimer les autres changements du dépôt ni les identifiants.

## Complément de code — DHCP, réenrôlement et statique L2

Les trois chemins sont désormais implémentés dans la source. **Aucune compilation, aucun test et aucune mutation du laboratoire n’ont été exécutés pour ce complément.** Les résultats PASS du rapport Chat antérieur ne qualifient pas ce nouveau code.

### DHCP en coexistence avec acquisition coordonnée

La commande de connexion DHCP peut utiliser `disconnect_before_apply: true` pour autoriser explicitement une interruption des autres sessions. La console affiche cette autorisation. Sans elle, une acquisition avec sessions actives répond `dhcp_acquisition_interruption_required`, sans drainage implicite.

Avec cette autorisation, le service mémorise les sessions et leurs modes, confirme leur fermeture, acquiert le bail puis les reconnecte à travers les contrôles ordinaires d’admission et de coexistence. Leurs identités de session sont conservées. Une nouvelle politique ou une dérogation empêche une restauration devenue périmée. Si le bail ne permet pas de restaurer une session précédente, la nouvelle connexion DHCP est retirée et la restauration des anciennes sessions est de nouveau tentée ; l’ordre reste en échec et les erreurs de récupération sont auditées.

Cette stratégie fournit une coexistence après acquisition **avec interruption consentie**, pas une acquisition DHCP sans coupure. Une deuxième session DHCP inconnue peut encore être refusée lors de la restauration ; le service annule alors la nouvelle acquisition au lieu de forcer un chevauchement. Le renouvellement d’un bail actif garde les contrôles périodiques déjà présents.

### Réenrôlement L2 après changement du LUID

Sur le client, service Tunnel arrêté et sous administrateur local élevé :

```powershell
& '<chemin-local>\Kermaria.Agent.exe' --reenrollment-csr '<profil-acces>' --organization '<organisation>'
```

La commande conserve l’ancien état d’enrôlement dans un historique protégé, vérifie l’organisation, le MAC et l’identité noyau, observe le nouveau LUID, crée une nouvelle clé machine non exportable et produit un CSR public. Le fichier protégé `reenrollment-request-<profil>.json` indique le LUID à approuver. La CA de laboratoire et l’autorité d’admission doivent approuver cette nouvelle demande selon leur politique habituelle ; aucune autorisation distante n’est fabriquée localement.

Après délivrance du certificat public DER approuvé :

```powershell
& '<chemin-local>\Kermaria.Agent.exe' --reenrollment-complete '<profil-acces>' '<certificat-public.der>' --organization '<organisation>'
```

La commande vérifie le certificat et sa clé, publie une nouvelle révision du manifeste machine avec le LUID et le certificat, et actualise le rattachement Windows du canal protégé. L’identité logique de carte reste identique. Un nœud créé depuis un paquet géré doit conserver son identifiant PnP déterministe. Le service ne redémarre pas automatiquement. Une étape partiellement échouée conserve les fichiers de diagnostic et interdit une connexion avec des identités incohérentes ; rejouer la finalisation après correction. Ne pas supprimer l’historique ou les anciennes clés pendant la recette.

### Adressage statique IPv4 L2

Le service peut configurer les adresses, routes IPv4 sur lien et DNS du profil central sur le miniport exact. Il journalise son intention avant les commandes natives, vérifie l’identité GUID/LUID/instance/MAC avant et après ces commandes, et utilise le magasin actif pour les adresses et routes. Le DNS est explicite à l’interface. Les commandes ont un délai borné et leurs sorties ne sont pas recopiées dans les journaux.

Le chemin automatique commence sur un miniport DHCP sans adresse IPv4 utilisable, DNS IPv4 ou passerelle préexistants. Une configuration statique déjà exactement conforme peut être empruntée et reste intacte à la déconnexion. Une configuration étrangère différente est refusée. Les paramètres créés par le service sont retirés après fermeture confirmée de la session ; le miniport revient à DHCP. Le journal est conservé si le nettoyage est ambigu. Après interruption du processus, il est repris sur le même miniport avant une nouvelle connexion. Les interfaces physiques ne sont jamais des cibles.

### Vérifications confiées à ChatGPT Chat

1. Compiler le HEAD courant de l’agent, de l’API et du Web. Aucun résultat de compilation n’est fourni pour ce complément.
2. Étendre le scénario existant avec une session L3 active, une demande DHCP sans consentement puis avec consentement. Vérifier l’échec sans consentement, le drainage explicite, le bail observé et la restauration des sessions. Inclure un bail incompatible : annulation du nouveau DHCP et état réel des sessions précédentes. Vérifier la révocation de politique pendant l’acquisition et le renouvellement DHCP.
3. Recréer le miniport L2, relever l’ancien et le nouveau LUID, faire la demande de réenrôlement, approuver avec la PKI isolée puis finaliser. Refuser un autre MAC, une autre organisation et un certificat lié à une autre clé. Vérifier le manifeste et le rattachement du canal avant redémarrage du service.
4. Sur une carte L2 propre, appliquer une adresse statique avec DNS et route distincte, attendre DAD et l’admission, vérifier le trafic puis le retrait des seuls paramètres créés. Vérifier un préfixe directement connecté, un échec partiel, une interruption du service et une configuration étrangère qui doit rester intacte.
5. Une restauration réseau ou de session non confirmée reste un échec. Ne pas en déduire une livraison complète du lot ni une signature valide du pilote NDIS.

La signature NDIS, la PKI et l’autorisation du nouveau LUID restent des prérequis externes. IPv6 reste non qualifié. L’adresse temporaire L3 reste celle autorisée par le profil et le relais.

## Nettoyage à terminer après recette

Les sorties locales temporaires du premier scénario peuvent être retirées après conservation des preuves. Sur l’hôte et la VM, les répertoires `managed-adapters-20261111` et le checkpoint ci-dessus sont les seules ressources nouvellement identifiées ici. Ne retirer ni la VM Speed8 entière ni ses ressources historiques sur la base de ce document. Le montage Veeam se trouve sur SRV-16 et son démontage reste distinct de la recette VPN.
