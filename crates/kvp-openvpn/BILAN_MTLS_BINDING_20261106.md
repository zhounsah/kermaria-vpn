# Liaison du contrôleur Windows à la session moteur — remise en standby

6 novembre 2026. **Code compilé et testé localement ; liaison au service mTLS
réel non raccordée, qualification VPN native de ce nouveau chemin non acquise.
Connected produit reste faux.** OpenVPN est mis en standby à la demande de
l'utilisateur après cette remise, sans nouvelle campagne.

## Provenance et périmètre

- Pilote autoritaire vérifié propre au départ et après le commit de code :
  `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\source`,
  `lab/p10-realdata-trial-01`,
  `95ed86191903a717cda8e63f9c945562b402d10a`.
- Worktree distinct :
  `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\openvpn-mtls-binding-20261106\source`.
- Branche : `codex/openvpn-mtls-binding-20261106`.
- Commit de code et tests : `20707da95a741688db01b73550791c36d5c2042b`.
- Toutes les écritures suivies restent dans `crates/kvp-openvpn/**`.
  `kvp-server`, `kvp-policy`, API/Web et documents centraux sont inchangés.
  Ce bilan local remplace la mise à jour centrale pour respecter le scope exclusif.
- Aucun changement au pilote, aucune intégration/cherry-pick, aucun push.
  Aucune mutation VM, production HOME.BZH, hyperviseur global, sécurité Windows
  ou phase 10E ; aucun refus réessayé ou contourné.

La mission nocturne, AGENTS, le bilan 12.5–12.7, les contrats des grants et les
rapports policy-v2 ont servi de référence. Les résultats historiques du tunnel
Windows restent rattachés à leurs propres révisions ; ils ne qualifient pas
la liaison ajoutée ici. Aucun sous-agent Terra High n'étant proposé par les
outils disponibles, le travail a été réalisé dans le modèle courant.

## Fonctionnalité livrée

`src/engine_binding.rs` contient une liaison non clonable, utilisée par le
contrôleur existant via `run_policy_with_engine`. Aucun second contrôleur,
émetteur de politique ou mécanisme TLS n'est ajouté.

Le lecteur `VerifiedPolicy` existant fournit la révision, le SHA-256 des octets
exacts signés et l'objet `OpenVpnTunnelGrant` déjà autorisé. Le contrôleur
conserve le DER du certificat épinglé, la reconstruction exacte du profil,
l'image et les DLL épinglées, le nonce durable et l'exclusion Windows existants.
Le contexte de liaison couvre donc également les deux certificats, le provider,
le hub/port, le nonce, le profil, l'image et le bail du grant signé.

À chaque contrôle, un challenge neuf de 256 bits vient de `ring::SystemRandom`.
Le service doit accuser réception du digest du contexte entier et fournir
l'identité de sa session mTLS effectivement admise : organisation, principal,
session, génération non nulle de 16 octets, certificat, hub et port. Le
contrôleur impose les correspondances avec le grant et conserve la première
identité ; changement de principal, de session ou de génération, même avec
le même certificat, provoque un refus irréversible. Les contrôles ultérieurs
et le teardown incluent aussi cette identité dans le contexte condensé.

Les étapes autorisées sont `BeforeSpawn → Suspended → Held → Released →
TlsObserved`. Après création atomique dans le Job, le PID est associé au
FILETIME lu sur le handle processus détenu. Le même couple est conservé jusqu'à
l'arrêt. Les contrôles ont lieu avant lancement, avant reprise du processus,
sous HOLD, autour de sa libération et pendant les lectures/surveillances.
Une attestation ancienne ne répond pas au challenge courant ; les reprises
de phase ou substitutions de processus sont refusées.

La preuve TLS transmise vient exclusivement du collecteur existant, après
l'unique barrière causale et son ACK sur le canal management authentifié :
epochs backend de la barrière, TLS 1.3, AES-256-GCM et état observé. Le collecteur
refuse les négociations répétées, reconnexions et pertes de canal. **Ces epochs
ne sont ni un exporter ni un identifiant cryptographique de session TLS** ;
la liaison porte sur la première négociation du même processus neuf détenu,
avec certificats/profil épinglés et canal continu. Aucun changement aux pins,
à HOLD ou à la comparaison des domaines temporels existante.

La politique signée et son journal sont relus par le contrôleur. Une révision
peut avancer si le grant exact reste identique et si le service reconnaît le
nouveau document courant. Régression, document différent à révision égale,
révocation, grant modifié, service indisponible ou génération remplacée arrêtent
le chemin. Le délai monotone initial n'est jamais prolongé par une réponse.
Chaque appel de service reçoit une échéance de 250 ms maximum, vérifiée au
retour. L'implémentation du service doit elle-même honorer cette échéance :
**un appel synchrone bloqué ne peut pas être préempté par ce contrôleur**.
Les délais management et d'arrêt natifs demeurent coopératifs.

## Frontière de confiance et fermeture par défaut

```mermaid
flowchart LR
    P[Politique v2 signée et journal courant] --> C[Contrôleur Windows existant]
    E[Service moteur mTLS de confiance, absent] -.->|session et révocation courantes| B[Liaison et challenge frais]
    C --> B
    C -->|Job, image et profil épinglés| O[Processus OpenVPN détenu]
    O -->|management authentifié, barrière HOLD et première TLS| C
    B -->|refus ou perte de service| T[Arrêt du Job, puis accusé de teardown]
```

`Authority` est une **frontière de code de confiance à implémenter par le
service**, pas une preuve d'origine par son seul type Rust. Son digest est un
checksum corrélé, **pas une signature ni une authentification de transport**.
Un adaptateur réel devra authentifier le service, lire une session admise
unique et sa révocation sous sérialisation, contrôler la politique/grant
courants et auditer les décisions avant de répondre. `BeforeSpawn` doit rester
une lecture sans réservation durable. Aucun adaptateur de transport, endpoint
ou service mTLS correspondant n'est fourni dans ce scope.

L'implémentation `UnavailableAuthority` refuse. La nouvelle entrée CLI
`LAB_ONLY <root> <anchor> policy-v2-mtls` retourne `NotConnected` avant lecture
des fichiers, consommation du nonce, socket ou processus. Elle ne permet aucune
injection d'attestation depuis un fichier ou l'environnement et aucun repli
vers `policy-v2`. Les anciens modes restent explicitement des bancs LAB_ONLY
avec `product_connected=false` ; ils n'acquièrent aucune identité produit.
Les types d'attestation ne possèdent pas de désérialisation JSON.

## Teardown et reprise incertaine

Le chemin opérationnel appelle `Admission::stop_and_record` : terminaison du
Job, attente de la fin sur le handle exact et confirmation de zéro membre
actif, puis accusé de teardown corrélé du service. L'accusé inclut le même
processus, la même identité/génération, le grant et un nouveau challenge.
Le service doit pouvoir enregistrer la fin d'une session déjà révoquée et
persister ce constat avant réponse.

L'accusé ne remplace jamais l'observation native du Job. Sans récolte ou sans
accusé correct, le témoin durable `active` n'est pas retiré ; une nouvelle
admission reste refusée. La suppression du secret management et du témoin
exact intervient ensuite selon le chemin existant. Une liaison terminée ne
peut être réutilisée et un refus antérieur n'est jamais transformé en succès.

Ce constat couvre le processus et le Job. **La restauration des TAP, adresses,
routes, DNS et filtres reste une preuve externe du banc opérateur existant.**
Aucun collecteur global OS ni nouvelle garantie anti-restauration de snapshot
n'est ajouté, et aucun nettoyage incertain n'est assimilé à une déconnexion
produit prouvée.

## Vérifications exécutées

Windows local, Rust/Cargo 1.99.1 GNU et LLVM-MinGW déjà présent. Variables
limitées au processus : ajout des répertoires Cargo et LLVM-MinGW au PATH,
`RUSTFLAGS=-C link-self-contained=yes`. Aucun téléchargement ni installation.
Sorties générées sous `crates/kvp-openvpn/target` uniquement.

| Commande | Résultat observé |
|---|---|
| `cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --all-features --locked --offline` | **111 réussis, zéro échec, trois ignorés**, code 0 |
| `cargo test --manifest-path crates/kvp-openvpn/Cargo.toml --locked --offline` | **33 réussis, zéro échec, deux ignorés**, code 0 |
| `cargo clippy --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --all-features --locked --offline -- -D warnings` | Code 0 |
| `cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check` | Code 0 |
| `git diff --check` | Code 0 |

Les deux ignorés historiques sont des opt-in Authenticode. Le troisième est le
worker interne lancé explicitement comme enfant par les tests de Job ; il est
ignoré dans l'énumération ordinaire et exercé par ces tests. Les tests Linux ne
s'exécutent pas sous Windows. MSVC, WDK, Rust minimal 1.88 et fonctionnement
Linux de la nouvelle liaison ne sont pas qualifiés par cette remise.

Les nouveaux essais couvrent : identité/génération changées, rejeu d'attestation,
service perdu ou révoqué, ordre des étapes/PID recyclé, politique remplacée,
avance de révision sans prolongation du bail, échéance dépassée par le callback,
expiration/recul d'horloge et accusé de teardown invalide ou rejoué. Un essai
relie le collecteur sur socket TCP réelle aux métadonnées reçues par le service
double ; les messages TLS restent fabriqués.

Le test du lecteur de politique utilise réellement signature Ed25519, fichiers,
journal, mutex et témoin Windows, avec certificat/signer fixtures. Il vérifie
aussi qu'un Job Windows est récolté après révocation simulée, qu'un accusé
erroné conserve `active` et que la réouverture refuse. Le seul retrait de ce
témoin synthétique appartient au nettoyage du test après ses assertions ;
aucune voie de récupération équivalente n'est exposée par le contrôleur.
Un autre test termine un vrai enfant Rust sous le même Job après révocation
du service double et vérifie l'accusé corrélé. **Ces enfants ne sont pas
OpenVPN ; ces essais ne prouvent ni mTLS réel ni tunnel.**

Une première commande ciblée avec un filtre `--exact` incomplet a sélectionné
zéro test ; la relance correcte en a exercé un avec succès. Le tableau ci-dessus
provient des suites complètes finales, pas de cette sélection vide.

Les résultats et SHA-256 des sorties sont dans
[le relevé local](evidence/engine-binding-local-20261106.json).
Les sorties complètes restent dans le worktree sous
`crates/kvp-openvpn/target/engine-binding-verification/*.log`.

## État à la mise en standby

**Implémenté et testé :** raccordement du contrôleur à la frontière de service,
contrôle du binding et de sa révocation, liaison aux observations de première
TLS et conservation fermée du témoin en cas de teardown incertain.

**Non raccordé/non qualifié :** adaptateur du véritable service mTLS moteur,
authentification de son transport, autorité indépendante courante, audit
durable réel de cette liaison et de sa fin, propriété OS globale et recette
OpenVPN Windows avec identité produit. Le scope interdit de modifier le
serveur/API ; aucun endpoint d'autorité n'a été inventé pour compenser.

Aucun essai OpenVPN en VM pour ce nouveau chemin. Le service nécessaire est
absent. Les anciens rapports laissent BitLocker serveur inconnu et la
restaurabilité actuelle des checkpoints non prouvée ; ils ne constituent pas
un préflight renouvelé. Aucun nouveau préflight ou lancement ne sera ouvert
après la demande de standby. Une future recette devra reprendre les contrôles
identité, isolation, BitLocker, checkpoint et rollback avant toute mutation.

**Remise de code vérifiable, produit et qualification native de la liaison
NO-GO. OpenVPN en standby ; pilote inchangé, 10E toujours suspendue.**
