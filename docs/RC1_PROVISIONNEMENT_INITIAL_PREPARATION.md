# Provisionnement initial d’une machine vierge — préparation RC1

**Préparé seulement ; pas de qualification d’une machine vierge dans ce lot.**
Le banc Speed8 possédait déjà sa clé CNG, son certificat Client Authentication
et un profil de transport signé. Le raccordement Web ne remplace aucun de ces
prérequis. Aucun nouveau certificat manuel n’a été créé pour la recette Rust.

## Contrats déjà disponibles

- L’enveloppe publique `kermaria-managed-enrollment-v1` lie organisation,
  machine, UUID d’enrôlement, WSS, pins serveur/client et expiration. L’export
  exige un enrôlement actif et une configuration publiée ; ce n’est ni une CSR,
  ni un certificat, ni le profil de transport complet.
- L’IPC `EnrollManagedMachine` exige SYSTEM ou un administrateur local élevé,
  vérifie le mTLS et la première configuration reçue avant persistance.
- Le profil central affecté référence `AccessProfileId`. Le service exige
  révision désirée/appliquée cohérente, permission UseVpn, protocole explicite
  et appartenance à la machine. Ce nom seul n’accorde pas le droit de données.
- Le moteur Rust lie le certificat authentifié à l’organisation, au hub, au
  port, au VLAN et à la MAC d’une politique Ed25519 vérifiée et anti-rejeu.

## Travaux nécessaires avant de déclarer le parcours vierge fonctionnel

1. Définir le contrat de demande d’identité VPN/machine avec la PKI LAB
   existante : SAN/UUID, usages autorisés, validation CSR, émission et refus
   d’un certificat d’une autre machine/organisation. Réutiliser les mécanismes
   CNG non exportables, jamais une CA de remplacement.
2. Distribuer sous ACL le certificat public accepté et le profil complet de
   transport signé, en liant son hash au `MachineProfile.Id` affecté. Le WSS
   actuel ne transporte pas ces paramètres complets : ne pas annoncer une
   distribution déjà fonctionnelle.
3. Raccorder la création/affectation au signataire séparé et à la confirmation
   de politique réellement appliquée. Protéger la reprise après interruption,
   les révisions, l’expiration et la révocation.
4. Qualifier sur une machine sans identité ni profil : installation 0.8.4 ou
   candidat identifié, CSR, approbation PKI, réception sous LocalSystem,
   import WPF, session Rust observée, ICMP/TCP, retrait du droit, nettoyage,
   désinstallation et conservation des journaux nécessaires.

L’outil `windows/client/update-enrollment` sait créer et accepter une identité
CNG d’**updater**, avec un SAN URI `urn:kermaria:update:LAB_ONLY:...`. Son contrat
ne doit pas être présenté automatiquement comme celui d’une identité VPN.
L’outil historique `--enrollment-csr` de l’agent vise le pilote de laboratoire ;
ne pas l’exécuter pour cette préparation L3 sans adaptation de contrat.
Leur présence fournit des mécanismes à réutiliser, pas une qualification vierge.

La prochaine campagne doit garder la PKI et les clés existantes lorsque
compatibles, consigner les identités approuvées et traiter les réattributions
à révision supérieure. Aucun effacement d’un journal anti-rejeu n’est un
mécanisme de réinitialisation acceptable pour une nouvelle démonstration.
