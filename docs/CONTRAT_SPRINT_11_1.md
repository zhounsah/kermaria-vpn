# Contrat commun Sprint 11.1 — LAB_ONLY

Version `11.1.0`, base Git `651416f`. Ce contrat lie le moteur Rust, Control API et le service Windows. Une réponse Web ne vaut jamais preuve d'application moteur.

## Identités et états

- `Organization {id}` isole toute lecture, commande, politique et session. Le moteur vérifie l'organisation du principal de contrôle et celle de la politique ; aucun identifiant fourni par le navigateur ne fait autorité.
- `Hub {organization,id}`, `Port {organization,hubId,id,clientId,mac,acl}`, `ClientEnrollment {organization,clientId,hubId,portId,certificateDerBase64,certificateThumbprint,adapterMac,profileId}`. Le certificat DER **public** permet de former le `Binding` de la politique v2 ; son SHA-256 doit égaler l'empreinte fournie. La MAC PnP et l'empreinte publique sont liées au port ; une valeur absente ou ambiguë est refusée.
- `SignedPolicyRevision {organization,revision,expiresAt,signature}` : seul le composant d'autorité signe avec Ed25519. L'API Web soumet une intention et ne détient jamais la clé privée. Le moteur vérifie signature, expiration, révision monotone, appartenance et ACL avant publication atomique.
- `EffectiveSession {organization,hubId,portId,generation,state}` vient uniquement de l'instantané moteur. `connected` exige une session QUIC et un port réellement connectés. Génération requise pour déconnexion.
- États du workflow : `requested` (intention durable auditée), `signed` (politique authentifiée), `applied` (révision effective confirmée par le moteur), `connected` (session observée). Une erreur ou un moteur indisponible n'avance jamais l'état.

La commande interne de laboratoire est `POST /internal/v1/enrollments` avec `organization`, `hubId`, `portId`, `vlanId`, `clientId`, `mac` (hexadécimal minuscule séparé par `:`), `certificateThumbprint` (SHA-256 hexadécimal minuscule), `certificateDerBase64`, `acl` (tableau directionnel `{fromPort,toPort}`), `idempotencyKey` (UUID) et `reasonHash` (SHA-256). Le moteur compare `vlanId` au VLAN du hub déterminé par la politique signée et refuse tout cas ambigu. La réponse porte `mode`, `organization`, `clientId`, `state`, `revision` ; `revision=0` n'est permis que pour `requested`. L'API ne transforme jamais `requested` en `applied`.

**Amendement 11.1.1 :** pour le premier port d'un hub administratif vide déjà journalisé, `vlanId` est explicite et `acl: []` est la seule proposition admise ; le port reste isolé par défaut. Pour un hub possédant déjà un binding signé, `acl` doit être non vide et le VLAN doit correspondre à celui du hub. L'absence du champ `acl` est toujours refusée. Une confirmation `applied` exige une politique signée effective ; la signature reste faite hors API Web.

**Amendement 11.1.2 :** l'état `connected` d'un client précis exige que l'instantané moteur expose l'empreinte SHA-256 du certificat public effectivement authentifié par mTLS pour la génération de session observée. L'API joint cet identifiant au binding enrôlé uniquement dans la même organisation et le même hub/port ; si l'identité est absente ou incohérente, l'interface affiche une session de port sans attribuer de client. La clé privée machine naît et reste dans le magasin machine Windows ; le réseau ne transporte qu'une demande de certificat publique et le certificat public émis. Une autorité distincte approuve et signe le certificat ; le Web n'accède jamais à la clé CA. L'agent refuse toute association certificat/clé/MAC/PnP non prouvée.

## Frontières et opérations

1. `POST /api/v1/enrollments` et mutations hub/port/ACL : Bearer admin, tenant du principal, `Idempotency-Key` UUID, raison, validation stricte, audit durable avant effet. Auditeur : 403. Rejeu identique : même résultat ; clé réutilisée avec charge différente : 409.
2. Control API transmet l'intention au moteur sur le canal interne loopback authentifié. Le moteur valide à nouveau tenant, rôle de commande, politique signée et révision ; refus par défaut si l'autorité est indisponible. Aucune clé privée ou PFX dans Web, HTTP, Git ou logs.
3. Le service Windows reçoit un profil machine approuvé contenant références publiques, CA publique, endpoint LAB_ONLY et binding miniport. Le service SCM, sous identité autorisée, protège le stockage machine et vérifie profil, certificat, MAC PnP et politique avant connexion. WPF demande `connect(profileId)` puis lit l'état du service ; WPF ne signe rien.
4. Les lectures API renvoient l'instantané moteur et `unavailable` si absent. Le profil `applied` ne signifie pas `connected`.

## Échecs obligatoires

Refuser cross-organisation, rôle auditeur en écriture, port/ACL/certificat/MAC manquant, politique fausse/expirée/révision ancienne, ancien `generation`, corps malformé, moteur ou audit indisponible. Une interruption entre signature et application laisse un état récupérable, sans connexion ni publication fictive.

## Critère de démonstration

Sur laboratoire privé seulement : Web → politique signée → moteur appliqué → profil machine → WPF → session moteur observée, puis fermeture par génération. Deux clients QUAL/C2 et ping miniport bidirectionnel sont requis pour déclarer le Sprint GO. Des tests locaux seuls sont des preuves de code, pas de cette démonstration.
