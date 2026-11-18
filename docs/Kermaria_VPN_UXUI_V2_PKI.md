# Kermaria VPN — Refonte UX/UI v2 : administration guidée et PKI

**Date : 16 novembre 2026**  
**Décisions utilisateur :** français par défaut, anglais disponible, interface opérationnelle inspirée de SoftEther VPN Server Manager, fonctions prédéfinies, **aucun identifiant technique obligatoire dans les formulaires courants**.  
**Statut :** spécification de conception, pas un composant déjà implémenté ni un déploiement.

## 1. Objectif

La console doit permettre à un administrateur de comprendre **ce qu'il est en train de faire** et de choisir une action connue. Éviter les formulaires bruts du type `Identifiant`, `Type de fournisseur`, `Paramètres` sans choix ni aide. Conserver un **mode expert** pour les capacités réelles avancées du moteur.

Au chargement, afficher une vue d'ensemble : état de configuration enregistré, état réellement observé du moteur, connexions si mesurables, et prochaines étapes. Les actions doivent être accessibles depuis une navigation explicite : **Vue d'ensemble · Réseaux VPN · Utilisateurs et accès · Connexions · Connexions entrantes · Certificats et sécurité · Journaux · Paramètres**.

## 2. Refonte « Certificats et sécurité » (PKI)

### Page principale — Certificats et sécurité

Sections :

1. **Certificat présenté aux clients** : nom public, émetteur, date d'expiration, utilisation TLS, état réellement constaté (si API observable). Boutons « Voir les détails » et « Choisir un certificat » ; **ne pas afficher de certificat actif supposé**.
2. **Choisir une méthode de gestion des certificats** : cartes préconfigurées compréhensibles avec statut de capacité, description et étapes. Les options proposées comme parcours cible :
   - **Autorité de certification Microsoft Active Directory (AD CS)** — utiliser une autorité Windows existante, sélectionner une autorité/son certificat public et un modèle autorisé, suivre renouvellement/révocation selon les possibilités réelles de l'API. **Ne pas déclarer cette intégration fonctionnelle tant que le moteur ne l'est pas.**
   - **Importer un certificat existant** — certificat + chaîne et clé privée compatible (PFX/PEM), contrôles de correspondance clé/certificat et dates, avec gestion sécurisée des secrets ; à activer uniquement si le backend le prend en charge.
   - **Certificat automatique ACME** — futur assistant pour un fournisseur ACME autorisé (ex. Let’s Encrypt), avec validation de domaine et renouvellement ; **indisponible tant qu'il n'est pas implémenté**.
   - **Configuration avancée / fournisseur personnalisé** — réservée aux intégrateurs, avec schéma et documentation ; statut « déclaration de configuration uniquement » si non raccordée au moteur.
3. **Autorités approuvées** : bouton « Ajouter une autorité de confiance » (import du certificat public, prévisualisation nom/émetteur/empreinte, validation de l'usage), plutôt que saisie obligatoire d'un `id` et d'une empreinte abstraite. Pour les cas non pris en charge, affichage explicite « Import non disponible dans cette version ».
4. **Révocation et renouvellement** : afficher fréquence, source CRL/OCSP et validité **uniquement si réellement obtenues**. Distinguer paramètres souhaités, configuration enregistrée et état de validation.

### Présentation de la sélection

```text
CERTIFICATS ET SÉCURITÉ

Certificat actuellement utilisé
  État : non vérifiable (aucune télémétrie disponible)
  [Consulter les détails] [Choisir un certificat]

Comment souhaitez-vous gérer les certificats ?

  [ Active Directory Certificate Services ]
    Utiliser une autorité Microsoft existante
    Disponibilité : intégration à qualifier

  [ Importer un certificat PFX / PEM ]
    Utiliser un certificat déjà délivré
    Disponibilité : à implémenter / vérifier

  [ Renouvellement automatique ACME ]
    Obtenir et renouveler des certificats automatiquement
    Disponibilité : à implémenter

  [ Paramètres avancés ]
    Fournisseurs personnalisés et ancrages de confiance
    Réservé aux utilisateurs expérimentés
```

**Important :** les options ci-dessus sont la **cible UX**, pas la preuve que le backend gère déjà chaque méthode. Les éléments indisponibles sont visibles mais non exécutables ; ils expliquent ce qui manque. Il ne faut pas qu'un choix de carte crée une déclaration `pkiProviders` générique qui laisse penser que la PKI fonctionne.

## 3. Supprimer la saisie des « identifiants » de l'interface courante

| Objet | Saisie utilisateur | Identifiant interne |
|---|---|---|
| Organisation | **Nom de l'organisation** | Créé automatiquement ; stable après création |
| Réseau VPN / hub | **Nom du réseau VPN** + type L2/L3 + organisation | Créé automatiquement, unique et stable |
| Pool IPv4 | **Nom facultatif**, plage CIDR et DNS | Créé automatiquement |
| Règle d'accès (ACL) | **Description facultative**, source, destination et action | Créé automatiquement |
| Connexion entrante | **Nom descriptif facultatif**, transport, adresse et port | Créé automatiquement |
| Fournisseur PKI | **Choix d'une méthode** et champs propres à cette méthode | Créé automatiquement **seulement si l'intégration existe** |
| Ancrage de confiance | **Importer un certificat** ou choisir son usage | Créé automatiquement |
| Module | **Choisir dans une liste de modules réellement disponibles** | Identifiant issu du manifeste du module, jamais inventé |

**Règles de génération** : identifiants valides selon le schéma backend, unicité vérifiée, conservation stricte des identifiants existants, stabilité des références entre organisations/hubs/ACL/transports. Ne pas renommer les IDs déjà enregistrés pendant une migration UX. Pour les nouveaux objets, génération automatique au moment de la création (ex. `crypto.randomUUID()` préfixé si les contraintes l'autorisent), contrôles d'unicité, validation et reprise en cas de conflit. Les noms visibles servent à reconnaître les objets ; si le backend ne dispose que d'un champ `id`, étendre d'abord le contrat de façon rétrocompatible avant de masquer partout le nom technique. Un ID technique peut rester consultable dans les détails avancés, mais **pas obligatoire en saisie**.

Ne pas remplacer un champ `id` par un texte caché vide : les anciennes règles de validation et les liens entre objets doivent continuer à fonctionner.

## 4. Comportement des formulaires

- Les assistants affichent les explications dans la langue choisie, sans jargon non défini ; aide courte près de chaque champ.
- Pour créer un hub : « Nom du réseau VPN », « Organisation », « Type de réseau : Ethernet (L2) / Routé (L3) » avec exemples ; aucun champ « Identifiant ».
- Pour créer un accès : proposer des modèles de règle comme « Autoriser ce sous-réseau », « Autoriser uniquement ces services », « Bloquer le trafic inter-organisations », puis afficher la portée exacte de la règle avant sauvegarde. **Aucun modèle ne doit s'appliquer silencieusement**.
- Pour les transports : choisir « Connexion TLS sécurisée », certificat, adresse, port ; afficher les contraintes et les services réellement disponibles, sans proposer des compatibilités SoftEther non implémentées.
- Boutons clairs : « Tester la configuration » (uniquement s'il existe un vrai contrôle), « Enregistrer », « Annuler ». Les deux phases « appliquer au brouillon » et « enregistrer sur le serveur » doivent être expliquées ; éviter deux boutons « Enregistrer » ambigus.
- Toujours préserver les contrôles de révision, l'audit, la confirmation des opérations sensibles et l'état réel séparé de l'état souhaité.
- L'installation d'origine reste neutre : aucun hub, réseau, certificat, route, utilisateur ou ACL prédéfinis **activés automatiquement** ; seuls les choix d'interface sont préconçus.

## 5. Modifications de code à planifier

- `server/web/src/CommercialApp.tsx` : navigation, page d'accueil, langue partagée.
- `server/web/src/ServerManager.tsx` : remplacer les champs `hubId`, `organizationId` manuels par noms compréhensibles et générations internes ; formulaires guidés.
- `server/web/src/ConfigurationEditor.tsx` : supprimer les champs de saisie d'identifiants des formulaires courants, génération sûre, sélection de modèles quand supportés, mode avancé séparé.
- `server/web/src/SecurityCenter.tsx` : page PKI compréhensible basée sur les **vrais états de capacité** et l'import de confiance prévu.
- `server/web/src/HubAccessManager.tsx` : droits avec modèles de règles et portée explicite.
- `server/web/src/App.tsx` : mutualiser i18n sans confondre données LAB et mode commercial.
- `server/web/src/styles.css` : navigation latérale, pages de tâches, responsivité, focus et contraste.
- API/contrats : vérifier quels certificats et fournisseurs sont réellement gérables avant de rendre leurs actions disponibles.

## 6. Critères d'acceptation

1. Première ouverture : français, bascule anglais disponible et persistante.
2. Création d'un hub, d'une organisation et d'une règle sans saisir le moindre « identifiant » ; IDs uniques et références valides dans le JSON envoyé au serveur.
3. Tout objet existant garde son identifiant technique et toutes ses dépendances.
4. La page PKI ne demande jamais « type de fournisseur » à taper librement en mode normal ; elle explique les modèles et leurs limites.
5. Aucun fournisseur PKI non raccordé n'est annoncé comme opérationnel ; aucune opération fictive de renouvellement ou d'import.
6. Installation commerciale toujours vierge par défaut ; rien n'est créé ou activé implicitement.
7. Les tests unitaires, compilation Web, non-régression API, droits et contrôle de révision passent ; les validations réelles de TLS et de certificats restent des essais séparés.
8. Aucun déploiement ni aucune modification de production n'est déclenché par la création de ce document.
