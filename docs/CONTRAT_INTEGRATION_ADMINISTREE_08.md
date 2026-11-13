# Contrat d’intégration administrée 0.8 — Web, WPF et multiprotocole

La branche `codex/v08-web-wpf-integration-20261113` consomme sans modification `Kermaria.ServiceProtocol.VpnProtocols`. Aucun autre catalogue n’est introduit, aucun moteur standard ou fichier NDIS n’est modifié.

## Commandes locales sur les profils administrés

L’IPC existant `Connect` utilise le UUID `MachineProfile.Id` lorsqu’un canal administré est configuré ; le fournisseur actuellement raccordé est L3 Kermaria/Wintun. Le nom `AccessProfileId` ne confère pas à lui seul de droit de connexion. Révision appliquée/désirée, affectation, organisation, permissions et protocole sont vérifiés dans le service.

Les profils natifs hors gestion centrale conservent leurs identifiants et leur chemin de connexion. Pour distribuer les protocoles standards dans une configuration centrale, le propriétaire multiprotocole doit définir l’association explicite `MachineProfile.Id` → protocole → fournisseur → autorisation serveur. Ne pas inférer cette association d’un nom affiché.

## Fichier public de rattachement et IPC additionnel

Définition unique : `shared/Kermaria.ManagedAdapters/ManagedEnrollmentBundle.cs`, schéma `kermaria-managed-enrollment-v1` et mode `LAB_ONLY`. Champs : scope machine/organisation/enrôlement, URL WSS exacte `ManagementChannel.Path`, empreintes SHA-256 serveur et client, expiration. Aucune clé, aucun secret, aucun jeton de compte. La console exporte au plus 24 heures de validité, dans la durée de l’enrôlement approuvé.

Endpoint GET `/api/v1/managed-adapters/{client}/enrollment-file` : permission serveur `managed.adapter.enrollment`, organisation du principal, binding actif non révoqué/non expiré, audit et absence de cache selon le middleware existant. Ce GET ne crée ni identité ni certificat.

Extension additive de la requête IPC v1 : `Operation="EnrollManagedMachine"`, `Enrollment=<ManagedEnrollmentBundle>`, sans ProfileId/Protocol/Override/Assignment/Traffic. Challenge aléatoire existant obligatoire. Le superviseur ET le tunnel exigent SYSTEM ou un administrateur local élevé. Un utilisateur simplement autorisé à utiliser le VPN ne peut pas rattacher/reconfigurer la machine.

`accepted` signifie : identité machine avec clé privée locale trouvée, négociation WSS TLS 1.3 avec validation de chaîne, révocation et pin serveur réussie, enrôlement accepté par le contrôleur, journal initialisé et configuration locale enregistrée sous ACL système/administrateurs. Aucun ordre distant n’est exécuté pendant la sonde d’enrôlement. Le worker de gestion démarre ensuite sans nécessiter de redémarrage du service.

`already_configured` signifie uniquement qu’un même rattachement local existe ; ce résultat ne prouve pas un contrôle d’autorisation en ligne. Un autre rattachement est refusé sans écrasement. Les fichiers ou certificats invalides, une approbation absente et une panne avant la persistance laissent le rattachement non configuré. Les journaux et configurations préexistants ne sont pas supprimés.

## Limites et dépendance réelle restante

Le certificat machine doit déjà être provisionné par la PKI autorisée. Ce fichier n’émet pas de certificat et ne contourne pas AD CS. Le profil d’accès transport signé reste provisionné par les mécanismes existants : le contrat `MachineProfile` transmis par WSS référence `AccessProfileId`, mais ne transporte pas les paramètres complets et l’autorisation signée de ce profil. Une installation entièrement vierge exige encore une distribution serveur de ces éléments, à coordonner avec l’autorité de configuration, sans inventer un second schéma de profil standard.

Le contrôleur Speed8 historique utilise un pair QUIC Windows LAB_ONLY ; le moteur Rust n’y est pas configuré. Son certificat serveur possède une clé Windows non exportable, tandis que le chemin Rust existant attend une clé PKCS#8. Ne pas exporter la clé ni créer une CA de remplacement pour masquer cette dépendance. Un contrat de signature CNG ou un provisionnement serveur autorisé et compatible est nécessaire pour la recette complète des hubs/ports/politiques Rust dans ce banc.

Le client final contrôle en plus la portée de la première configuration reçue par le WSS authentifié : organisation, machine et UUID d’enrôlement doivent être exactement ceux du fichier. L’export exige une configuration centrale préalablement publiée. La sonde ne confirme pas une application, n’exécute aucun ordre et ne persiste aucun journal avant cette comparaison.
