# Configuration WireGuard Linux liée aux grants signés — LAB_ONLY

Ce lot part du pilote `cd0dd0c675467063b5a74b80b0decf691fb55e6e`, dans
le worktree distinct `s12-wg-policy-bound-lab`, branche
`codex/s12-wg-policy-bound-lab`. Il relie le banc natif `LinuxLabPair` aux
vérifications existantes de `VerifiedPolicy`, de `verify_provider_binding` et
du registre local `LabKeyLease`. Les modifications restent dans ce crate.

## Parcours livré

1. `LinuxLabPair::prepare` ou `prepare_sealed` vérifie les deux opt-in, le
   binaire externe épinglé, root et le module WireGuard déjà chargé. Le banc
   crée trois namespaces anonymes neufs, établit leurs baselines puis produit
   les deux clés avec le vrai `wg`. Aucune interface WireGuard, veth, adresse
   de tunnel, route explicite ou socket UDP WireGuard n'est encore créée.
   Seul `lo` est activé dans les namespaces neufs.
2. `PreparedLinuxLabPair::public_keys` expose uniquement les deux clés publiques.
   Les clés privées restent dans des memfd scellés, sans passage dans les
   arguments, les variables d'environnement ou les captures du parent.
3. Un émetteur externe doit signer une politique incluant ces clés exactes.
   Cette API ne signe, n'émet et ne modifie aucune politique. La préparation
   peut être annulée par `close`, avec preuve de retour aux baselines.
4. `activate_signed_lab` exige une politique vérifiée, son journal courant,
   deux sélections complètes, un emprunt mutable du bail de registre et une
   horloge explicite. Il vérifie les deux clés générées contre les grants
   signés et le registre. Les organisations, hubs et providers doivent être
   identiques ; les ports et les certificats référencés doivent être distincts.
   Les sélections suivent l'ordre des clés publiques de préparation.
5. Chaque sélection doit être WireGuard/L3, sans DNS, avec exactement le `/32`
   du banc associé à cette clé : `10.254.68.1/32` ou `10.254.68.2/32`. La liste
   provient des mêmes constantes que la configuration native. Les substitutions,
   listes vides, élargissements de préfixe et doublons sont refusés.
6. Avant la première création de lien, les baselines hôte et namespaces sont
   relues. Une modification depuis la préparation entraîne la quarantaine.
   Le banc configure ensuite exclusivement sa topologie fixe existante.
   La clé de l'appareil i et son `/32` deviennent le peer et AllowedIPs de
   l'autre appareil. Les routes sont vérifiées par correspondance exacte avec
   les grants ; aucun next-hop, endpoint, DNS ou nom de lien fourni par
   l'appelant n'est traduit en commande native.
7. `PolicyBoundLinuxLabPair` conserve l'emprunt du bail pendant la configuration,
   le trafic et le nettoyage. Les contrôles d'autorité sont répétés pendant
   les étapes de configuration, avant/après chaque ping, et après les
   observations finales. Un échec ferme définitivement cette instance et
   déclenche le nettoyage sous contrôle de propriété native.

L'API historique `start`/`start_sealed` reste un banc LAB sans contrôle de
politique. Elle partage désormais la préparation et la configuration avec le
nouveau parcours. Aucun `Backend` produit n'est déverrouillé par ce lot.

## Temps, échecs et durée de vie

`SystemLabClock` lit le temps Unix du système. Le garde refuse un temps observé
inférieur au précédent. `LabClock` permet aussi un fournisseur externe qui
signale son indisponibilité ; les horloges injectées dans les tests dégradés
sont explicitement synthétiques. La politique doit rester courante dans le
`RevisionStore` tenu et dans l'ancre du registre.

Expiration, retour d'horloge, perte d'ancre, mauvais certificat, clé ou contexte
produisent `Stage::PolicyBinding`. Ils n'invalident pas à eux seuls la propriété
des ressources déjà créées : leur suppression reste possible après vérification
de cette propriété, même si la politique a expiré. Une erreur native ou une
perte de propriété conserve les règles antérieures de quarantaine et peut
laisser une preuve de rollback incomplète. Un second `exercise` après échec
reste refusé, même si l'horloge ou l'ancre redevient favorable.

L'ordre des champs du garde et l'ordre des variables lors de l'activation
conservent le bail jusqu'après le nettoyage, y compris sur abandon normal.
`Drop` demeure une tentative sans preuve publiée ; `close` ou les faits de
rollback de l'erreur sont nécessaires pour revendiquer une restauration.

Les critères de retour arrière sont ceux du banc existant : liens, routes
IPv4/IPv6 et listeners UDP des namespaces revenus aux baselines, handles
fermés, aucune référence de processus aux namespaces et baseline hôte intacte.

## Frontière de sécurité et limites

Le résultat positif établit une correspondance de configuration LAB entre des
clés réellement générées, des sélections signées et un registre local tenu.
Il ne prouve ni une session mTLS Kermaria active, ni la possession du certificat
référencé, ni les droits d'un utilisateur réel. Les routes d'un grant décrivent
des destinations autorisées ; leur égalité avec les AllowedIPs fixes du banc
ne constitue pas un protocole d'attribution d'adresse source à un client.
Ce banc ne transforme pas cette égalité en admission ou filtrage produit.

`kvp-policy::authorize_provider` continue de refuser WireGuard. La fonction
`attest_handshake_possession` reste fermée ; aucun timestamp de handshake ne
la déverrouille. Le serveur, son refus d'admission et ses états ne sont pas
modifiés. Aucun résultat n'est nommé `Connected`.

L'ancre indépendante et globale de production, l'authentification de session,
la liaison cryptographique session/clé et le contrôle distribué de révocation
restent absents. Le contrat de sérialisation de `RegistryAnchor` doit être
respecté par l'appelant ; aucun fournisseur de production n'est livré.
Les contrôles sont synchrones : une commande native déjà lancée peut se
terminer avant le contrôle suivant. Un garde inactif ne surveille pas en
arrière-plan une révocation ou l'expiration ; il ne faut donc pas l'utiliser
comme service VPN permanent. Root, noyau, horloge OS et outils protégés restent
des hypothèses de confiance LAB. Crash brutal et récupération ne sont pas
qualifiés. Windows n'est pas qualifié par ces essais Linux/WSL.

## Recette et distinction des preuves

Les tests ordinaires n'exécutent pas les essais natifs ignorés. Les trois
nouveaux tests ordinaires emploient de vraies signatures Ed25519 de `ring`, les
vrais validateurs de politique et des fichiers de registre réellement verrouillés
sur tmpfs. Émetteur éphémère, certificats factices, ancre en mémoire, clés
publiques de fixture et horloges de défaut restent des éléments de simulation.
Aucune clé privée ou HMAC de test n'est conservée dans Git.

Les deux tests opt-in utilisent réellement l'ELF `wg` déjà qualifié, épinglé par
son empreinte indépendante, et WireGuard noyau dans de nouveaux namespaces.
L'essai positif utilise `SystemLabClock` et une politique de test signée avec
une période courante. L'émetteur, les certificats et l'ancre restent des fixtures,
y compris pendant cet essai natif. Les défauts d'horloge et d'ancre sont injectés.

Commandes depuis le worktree sous WSL Ubuntu 26.04 :

```sh
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml
cargo fmt --manifest-path crates/kvp-wireguard/Cargo.toml -- --check
cargo clippy --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --lib -- -D warnings

export KVP_WG_NATIVE_ADAPTER=LAB_ONLY
export KVP_WG_LAB_BINARY=/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/s12-wg-native-adapter/crates/kvp-wireguard/artifacts/extracted/usr/bin/wg
cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --lib linux_policy_lab::tests::native_ -- --ignored --nocapture --test-threads=1

# Non-régression du banc natif historique après la séparation préparation/configuration
cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --test linux_native_adapter -- --ignored --nocapture --test-threads=1
cargo test --locked --offline --manifest-path crates/kvp-wireguard/Cargo.toml --lib real_partial_setup_rolls_back_and_ownership_loss_quarantines -- --ignored --nocapture --test-threads=1
git diff --check
```

Le binaire externe n'est ni copié dans ce commit ni installé. Son SHA-256 attendu
est `8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4`.
Les essais natifs doivent rester séquentiels pour interpréter la baseline hôte.
Un refus d'opt-in, de provenance ou de capacité n'est pas contourné et ne
déclenche aucune substitution par fixture.

## Résultats exécutés le 6 novembre 2026

Environnement : WSL `Ubuntu-26.04`, Linux, uid 0, module WireGuard déjà présent,
`rustc 1.93.1`, `cargo 1.93.1`, registres de test sur `/tmp` de type tmpfs.
L'empreinte du binaire externe a été relue et correspond à la valeur attendue.
Compilation et exécution sont en profil Debug ; aucune compilation ou session
Windows n'est revendiquée.

| Commande de la recette | Résultat final | Nature de la preuve |
| --- | --- | --- |
| `cargo test --locked --offline` | code 0 ; 54 unitaires et 7 intégration réussis ; 5 tests natifs ignorés par défaut | Fixtures, signatures réelles, journaux et verrous locaux ; aucune session native par cette commande |
| `cargo fmt … -- --check` | code 0 | Formatage |
| `cargo clippy … --lib -- -D warnings` | code 0, aucun avertissement | Compilation et analyse statique de la bibliothèque |
| `--lib linux_policy_lab::tests::native_ …` | code 0 ; 2 tests réussis, 55 filtrés | Vrai wg/noyau, nouveaux namespaces ; autorité de test |
| `--test linux_native_adapter …` | code 0 ; 1 test réussi | Non-régression du trafic natif historique et du démontage |
| `--lib real_partial_setup_rolls_back_and_ownership_loss_quarantines …` | code 0 ; 1 test réussi | Quatre rollbacks natifs vérifiés ; deux quarantaines avec baseline de namespace explicitement non restaurée |
| `git diff --check` | code 0 | Absence d'erreur d'espacement du patch |

Sortie du nouveau banc natif signé :

```text
native_signed_lab fault=0 rollback=verified admission=closed
native_signed_lab fault=1 rollback=verified admission=closed
native_signed_lab fault=2 rollback=verified admission=closed
native_signed_lab fault=3 rollback=verified admission=closed
native_signed_lab fault=4 rollback=verified admission=closed
native_signed_lab fault=5 rollback=verified admission=closed
native_signed_lab fault=6 rollback=verified admission=closed
native_signed_lab fault=7 rollback=verified admission=closed
native_signed_lab fault=8 rollback=verified admission=closed
native_signed_lab handshakes=2 icmp=bidirectional teardown=verified authority=fixture admission=closed
```

Les défauts 0–8 représentent respectivement : clés signées inversées,
expiration avant configuration, expiration avant trafic, recul d'horloge,
horloge indisponible, ancre indisponible, expiration pendant la configuration
underlay, expiration avec un appareil WireGuard déjà configuré et expiration
après le premier ping natif. Chaque scénario consomme de nouveaux namespaces
et vérifie tous les critères du rollback. Le positif vérifie deux handshakes,
des transferts RX/TX non nuls et deux réponses ICMP dans chaque sens, avant
démontage vérifié.

Les quarantaines du banc historique sont des refus attendus après altération
réelle de propriété : handles libérés, aucune référence de processus aux
namespaces et baseline hôte intacte, mais `namespace_baselines_restored=false`.
Elles ne sont pas comptées comme restaurations complètes.

Les trois nouveaux tests ordinaires couvrent aussi mauvais certificat et
protocole, contexte inter-organisation/hub/provider, ports ou certificats
réutilisés, couche L2, route élargie/vide/inversée, DNS ajouté, clés dupliquées
ou nulles et nouvelle révision annoncée par l'ancre. L'admission WireGuard de
`authorize_provider` reste refusée dans le cas positif signé.

L'erreur initiale de la fixture de politique (binding du hub de destination
absent) a été corrigée avant ces relances. Aucun validateur n'a été assoupli.
HOME.BZH et les VM/hyperviseurs n'ont pas été consultés ou modifiés par ce lot.
La phase 10E demeure suspendue.
