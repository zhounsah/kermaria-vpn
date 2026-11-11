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

## Limites de code encore explicites

- DHCP — l’ouverture initiale en coexistence reste refusée sans bail observé. Le code accepte l’ajout de sessions après un bail vérifiable. Lever ce refus nécessite un mécanisme d’isolement de l’acquisition ; retirer le contrôle seul serait incorrect.
- L2 recréé — le changement de LUID peut exiger un nouvel enrôlement authentifié. Le service signale `ethernet_enrollment_required`. Il ne réécrit pas silencieusement une autorisation liée à l’ancien LUID.
- IP temporaire — l’adresse L3 est celle du profil autorisé et de l’admission. Une autre adresse exige un profil ou une admission autorisant cette adresse. Le formulaire et la dérogation ne peuvent pas accorder ce droit.
- Adressage statique L2 — le fournisseur actuel vérifie les paramètres Windows préconfigurés. Le formulaire de configuration ne constitue pas un moteur d’application de ces paramètres.
- IPv6 — non qualifié ; Tout Internet vise IPv4.
- Signature NDIS — dépendance extérieure au code. Aucun certificat ni portail de signature n’est fabriqué par la préparation du canal.

Ces limites ne sont pas des tests manquants et ne doivent pas être requalifiées comme implémentées par une recette réussie sur un cas plus restreint.

## Nettoyage à terminer après recette

Les sorties locales temporaires du premier scénario peuvent être retirées après conservation des preuves. Sur l’hôte et la VM, les répertoires `managed-adapters-20261111` et le checkpoint ci-dessus sont les seules ressources nouvellement identifiées ici. Ne retirer ni la VM Speed8 entière ni ses ressources historiques sur la base de ce document. Le montage Veeam se trouve sur SRV-16 et son démontage reste distinct de la recette VPN.
