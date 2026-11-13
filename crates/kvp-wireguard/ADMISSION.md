# Admission WireGuard bornée — contrat pour le moteur

## Amendement de revue — temps réellement écoulé, 6 novembre 2026

Base de l'amendement : `35773103de315dd6ac23238b2acb0f5867f59150`, même worktree
et branche `codex/wg-engine-admission-20261106`, sans modification du pilote.
La relecture post-callback du lot ci-dessous réutilisait le timestamp d'entrée
et replaçait l'origine du délai monotone après le callback. Le résultat pouvait
donc sortir alors qu'une nouvelle échéance était déjà dépassée.

La borne temporelle de sortie est désormais `now + ceil(temps monotone écoulé
depuis l'entrée)`. Elle alimente `verify_provider_selection`, `check_live` et
`check_evidence`. L'arrondi supérieur tient compte de la précision en secondes
de `now` et peut refuser précocement. Une addition impossible ou un recul de
l'horloge monotone ferme le bail. Le timestamp d'entrée doit toujours être
fraîchement fourni par l'horloge de confiance du moteur ; cette projection ne
fournit pas une nouvelle autorité de temps ou de révocation.

L'échéance monotone raccourcie conserve son origine **avant** l'opération :
`started + (expires_at - now)`, bornée aussi par le délai déjà détenu. Aucune
durée de callback n'est recréditée. Un dernier contrôle de temps écoulé inclut
les lectures post-opération du registre et de l'autorité avant publication.
Toute erreur laisse le bail invalidé définitivement. La signature publique,
les prérequis d'admission et le contrat de nettoyage/fencing restent inchangés.

Régression reproduite sur le code précédent, muni du nouveau test : callback
de **10 secondes réelles**, bail ramené à `now + 5`, échec attendu observé :
`expired shortened lease published Ok(42)` ; **0 réussi, 1 échec**, code 101.
Deux autres cas vérifient l'absence de report du délai après un callback de
1,1 seconde et le refus d'une preuve de sortie datée avec l'ancien timestamp.
Les politiques et l'autorité de ces tests sont des fixtures/doubles explicites ;
le temps monotone et les attentes sont réels. Aucun VPN natif n'est lancé.

Vérifications corrigées sous WSL Rust/Cargo 1.93.1, cache préexistant,
`--locked --offline` :

| Commande | Résultat observé |
| --- | --- |
| `cargo test --manifest-path crates/kvp-wireguard/Cargo.toml --locked --offline` | **Code 0 : 78 tests exécutés réussis + 1 doctest négatif réussi**, cinq opt-in natifs ignorés. Les **17 tests admission** incluent les trois nouvelles régressions ; le cas 10 s / 5 s réussit après son échec reproduit avant correction |
| `cargo fmt --manifest-path crates/kvp-wireguard/Cargo.toml --check` | **Code 0** |
| `cargo clippy --manifest-path crates/kvp-wireguard/Cargo.toml --locked --offline --lib --test admission -- -D warnings` | **Code 0**, aucun avertissement |

Les sorties de test sont `54 passed` unitaires, `17 passed` admission,
`6 passed` proof, `1 passed` provider binding et `1 passed` doctest, sans échec.
Les artefacts de cette reprise sont dans le répertoire dédié
`BuildRuns/wg-engine-admission-20261106/target-wg-amend`, et `TMPDIR` est recréé
explicitement dans `/dev/shm` à chaque invocation. Aucun test serveur, VM ou
WireGuard natif n'a été relancé pour cet amendement local à la crate.

## Actualisation — revalidation après opération, 6 novembre 2026

Base pilote vérifiée : `81ac6bc3b2fb8790a817fd5009eaa19f35c79133`.
Branche isolée : `codex/wg-engine-admission-20261106`.

`with_authorization` relit maintenant **la sélection signée, le registre et
l'autorité indépendante après le callback**, avant de rendre son résultat.
Auparavant, cette frontière de sortie ne contrôlait que l'annulation locale et
le délai monotone. Une perte de session, d'epoch, de registre ou de possession
survenue dans le callback pouvait donc laisser sortir son résultat avant le
contrôle suivant. La relecture ferme le bail sur erreur ; une restauration
ultérieure de l'autorité ne le rouvre pas. Une échéance raccourcie est conservée,
sans renouvellement du bail initial.

Cette détection n'annule pas les effets déjà réalisés dans le callback.
Le compositeur doit conserver la réservation, imposer le fencing et vérifier
le démontage natif. L'autorité doit toujours sérialiser les mises à jour selon
le contrat ci-dessous. Aucune implémentation positive de production n'est ajoutée.

Validation WSL Rust/Cargo 1.93.1, `--locked --offline` : **75 tests exécutés
réussis et 1 doctest négatif réussi**, cinq essais natifs opt-in ignorés.
Les 14 tests `admission` incluent deux nouvelles régressions : sept changements
d'autorité pendant le callback, puis raccourcissement de l'échéance à la sortie.
Leur autorité reste explicitement un double. Formatage et Clippy strict
`--lib --test admission` passent. Aucun handshake, trafic, peer OS, révocation
native ou `Connected` n'est démontré par cette actualisation.

La composition côté moteur et ses limites sont décrites dans le
[bilan du chantier](../kvp-server/SPRINT12_7_WIREGUARD_RESULTATS_20261106.md).
Les résultats et la base du lot d'origine sont conservés ci-dessous.

Base étudiée : `95bbb250a24254e23ec15113f65fdd810e621dbb`, branche pilote
`lab/p10-realdata-trial-01`. Développement isolé dans
`codex/s12-wg-provider-admission`, sans modification du pilote ni du moteur.

**État : API Rust compilée et testée sur fixtures LAB_ONLY, admission produit
toujours indisponible.** Aucun vérificateur natif de possession, autorité globale,
adaptateur moteur ou peer produit n'est livré par cet incrément. Le contrat
introduit une frontière explicite pour cette intégration future. Il ne constitue
pas une preuve que ses prérequis externes sont satisfaits.

## Pourquoi conserver le refus générique

`VerifiedPolicy::authorize_provider` continue de refuser WireGuard. Cette API
ne reçoit ni session authentifiée, ni preuve de possession WireGuard, ni bail
du registre. `verify_wireguard_provider_binding` vérifie la sélection signée
et appelle le registre ; il ne prouve pas la possession. Le candidat existant
et `attest_handshake_possession` gardent leur sémantique : une observation
`latest-handshakes`, même récente, ne permet aucune admission.

Le nouveau module `admission` réutilise le même contrôle exact des routes du
peer et du grant, extrait dans un helper privé commun aux deux chemins. Il ne
modifie pas le format de politique, les clés de confiance ou les règles de
validation cryptographique. Aucune primitive cryptographique n'est ajoutée.

## Contrat d'autorité obligatoire

`AdmissionAuthority: WireGuardKeyRegistry` est une frontière de confiance,
sans implémentation de production et sans implémentation automatique pour
`LabKeyLease`. Un registre local ou une observation OS ne suffit pas.

Avant de renvoyer `AuthorityEvidence`, son implémentation doit vérifier et
sérialiser, pour le `AdmissionScope` exact :

- la politique effective courante, par hash et révision, ancrée indépendamment
  du fichier local et résistante au rollback ;
- la réservation exclusive de la clé et de son affectation entre toutes les
  organisations et tous les hôtes concernés ;
- une session mTLS vivante, liée au certificat signé, avec chaîne valide,
  possession du certificat et révocations à jour ;
- la possession authentifiée de la clé WireGuard exacte, fraîche et liée à
  cette session, au scope et à l'epoch d'autorité, avec anti-rejeu ;
- la propriété des ressources et le fencing pendant l'opération.

La méthode reçoit le grant complet, le hash signé, le peer et les octets de
clé publique. La preuve de possession ne peut pas être une valeur envoyée par
le client, un timestamp `wg show` ou le seul résultat d'une signature du grant.
Son mécanisme natif reste à développer et qualifier avec des bibliothèques
et protocoles éprouvés. `AuthorityEvidence` n'est pas une preuve cryptographique
autonome : c'est le résultat interne d'un composant de confiance. Le type Rust
ne peut pas prouver qu'une implémentation respecte ce contrat ; les tests
utilisent explicitement un double et n'en apportent aucune preuve native.

L'autorité doit rester propriétaire de sa réservation pendant l'emprunt, y
compris en cas d'échec de `admit`, et jusqu'au démontage natif vérifié. Un refus
ne permet pas de libérer aveuglément des ressources déjà actives. Un changement
de politique, de session ou une révocation doit être sérialisé ou provoquer le
fencing et la fermeture du datapath par l'autorité intégrée.

## Bail et consommation par le moteur

`admit(policy, request, peer, now, store, authority)` :

1. Impose WireGuard L3, l'organisation et les routes exactes du peer, puis le
   certificat, hub/port, provider, routes avec next-hop, DNS et clé du grant
   signé via les contrôles existants et le registre.
2. Appelle l'autorité indépendante ; une absence de preuve/session, une
   révocation ou une incertitude d'autorité/registre reste un refus.
3. Refuse une session nulle, un epoch nul, un contrôle daté différemment de
   `now` ou une échéance déjà atteinte. `now` doit être une horloge de confiance.
4. Produit un `AdmissionLease` non clonable, non sérialisable, conservant
   l'emprunt mutable de l'autorité. L'échéance est le minimum de `now + 30 s`,
   l'expiration signée et celle de l'autorité. Une échéance `Instant` calculée
   avant les contrôles empêche une horloge fournie figée de prolonger le bail.

Pour chaque action sensible, le moteur devra appeler
`lease.with_authorization(policy, store, now, |permit| ...)`. Ce contrôle
reconstruit la demande depuis la sélection immuable, revalide politique et
registre, appelle à nouveau l'autorité et impose la même session et le même
epoch. Il refuse le recul de temps, une nouvelle politique ou un ancien
`VerifiedPolicy` retenu après avancement du journal. Un contrôle peut raccourcir
le bail ; il ne peut jamais le renouveler.

Le callback reçoit un `OperationAuthorization` emprunté avec `scope()`,
`expires_at()`, `remaining()` et `is_current()`. Le moteur peut y lire la
sélection exacte pour construire son opération et appliquer l'échéance
effective, y compris raccourcie lors du dernier contrôle. Une copie du grant
ou un résultat du callback reste une description sans autorité ultérieure.
Les travaux détachés qui survivent au callback ne respectent pas ce contrat.

`revocation_handle()` fournit une annulation locale à sens unique, utilisable
depuis un autre thread. Un refus d'un contrôle, une expiration, une révocation
ou un panic du callback ferme définitivement le bail. Une révocation ou une
expiration observée après le callback empêche de retourner un succès ; elle
n'annule pas les effets déjà produits. Le moteur doit alors conserver la
réservation propriétaire et effectuer un rollback vérifié ou une quarantaine.
La destruction du bail ferme l'autorisation locale sans toucher au réseau.

Cette API n'offre ni annulation automatique d'un peer noyau, ni surveillance
continue, ni suppression de routes/DNS, ni teardown natif, ni état `Connected`.
Le backend produit reste fermé. Une intégration réelle devra démontrer les
contrôles externes, la durée bornée de l'opération, la révocation du datapath,
l'audit sans secrets et le retour arrière avant toute ouverture produit.

## Vérification hors ligne

Les tests utilisent des politiques réellement signées par des clés Ed25519
éphémères, un journal de révision local et une **fausse autorité vivante**.
Ils ne créent aucune connexion ni configuration WireGuard. Les douze nouveaux
essais couvrent sélection exacte, refus de l'autorité/possession/session,
registre indisponible, changement de clé/routes/DNS/certificat, preuves
périmées/futures, échéances bornées et non renouvelables, révocation externe
locale, recul et gel d'horloge, changement de session/epoch et de politique,
panic et révocation pendant le callback. Un doc-test négatif vérifie que le
permis emprunté ne peut pas sortir du callback.

En WSL Ubuntu, les sorties de build et fichiers temporaires sont placés dans
des répertoires dédiés sous `/dev/shm`, car `/` et `/tmp` étaient pleins. Le
cache préexistant Windows est utilisé sans téléchargement :

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export TMPDIR=/dev/shm/kvp-s12-wg-admission-tmp
export CARGO_TARGET_DIR=/dev/shm/kvp-s12-wg-admission-target
export CARGO_BUILD_JOBS=2
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml
cargo clippy --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml \
  --lib --test admission -- -D warnings
cargo test -p kvp-policy --locked --offline
RUSTC=/opt/kvp-rust188/bin/rustc \
  CARGO_TARGET_DIR=/dev/shm/kvp-s12-wg-admission-msrv-target \
  cargo check --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml
```

Résultats dans ce worktree, Cargo/Rust système `1.93.1`, sans essai natif :

| Vérification | Résultat observé |
| --- | --- |
| Suite WireGuard hors ligne | **73 tests exécutés réussis** : 54 unitaires et 19 intégration, dont les 12 nouveaux ; **5 opt-in natifs ignorés**. |
| Doc-test de durée de vie | **1 réussi** : le code qui fait sortir le permis échoue bien à compiler. |
| Politique hors ligne | **17 tests réussis** : 6 unitaires et 11 grants ; tests spécifiques Windows exclus sous Linux. |
| Clippy bibliothèque et nouveau test `admission`, `-D warnings` | **Code 0**, aucun avertissement. |
| Compilation de la bibliothèque avec `rustc 1.88.0` | **Code 0** via `cargo check --locked --offline` ; aucune suite de tests réexécutée avec ce compilateur. |
| Formatage de la crate et `git diff --check` | **Code 0**. |

La première tentative utilisant le cache WSL par défaut a refusé la résolution
de `libc`, avant compilation. La relance avec le cache préexistant ci-dessus
réussit. Le contrôle Clippy strict de toutes les cibles rencontre un défaut
préexistant dans `tests/provider_binding.rs:161` (`drop_non_drop` sur
`drop(leased)`), fichier inchangé par ce lot. Aucun avertissement n'est masqué.
