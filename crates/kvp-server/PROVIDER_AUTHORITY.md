# Autorité du moteur et inventaire réel — LAB_ONLY

> Reprise isolée depuis `81ac6bc`, 6 novembre 2026 : le
> [moniteur de binding WireGuard](SPRINT12_7_WIREGUARD_RESULTATS_20261106.md)
> rapproche maintenant une session mTLS réellement admise de son grant signé,
> de sa génération, de sa clé publique et de ses droits L3 exacts. Cette
> consultation Rust ne fournit ni possession WG ni réservation globale.
> Aucun endpoint supplémentaire, aucune activation et aucun `Connected`.

> Extension du 6 novembre 2026, base `cdcb35b` : un
> [propriétaire Linux en namespaces privés](MACHINE_OWNER_LAB.md) collecte et
> réserve réellement un tuple interface/route/DNS dans un LAB neuf, avec journal
> HMAC, anti-rejeu et quarantaine. Cette portée ne satisfait pas l'inventaire
> machine complet : `PlanningAuthority::snapshot()` reste `None`, le plan reste
> refusé et aucune admission ou connexion produit n'est ouverte. Les paragraphes
> ci-dessous décrivent le lot moteur d'origine.

Base de ce chantier : `c6f85dd29cd057b0bc77233040634b7355498822`.
Branche isolée : `codex/s12-engine-provider-authority`.

Le serveur installe désormais une `EngineAuthority` dans chaque
`StatusService`. Cette source lit les objets réellement détenus par le moteur ;
elle remplace l'absence de source dans `StatusState.authority`. Elle ne remplace
pas le propriétaire global des ressources du système. **Aucun provider positif
ni chemin d'activation n'est acquis par ce lot.**

## Ressources observées et chaîne d'identité

`GET /internal/v1/provider-authority?organization=...` exige le jeton de contrôle
et l'organisation du moteur. Le jeton de lecture reçoit 401, une autre
organisation 403, une source incohérente 503. Les réponses réussies portent
`Cache-Control: no-store` et conservent `mode: LAB_ONLY`,
`scope: engine_virtual_resources`, `coverage: configured_resources_only`,
`machineOwnership: unavailable`, `activation: unavailable`, `fallback: false`.

La collecte, sous le même verrou moteur que les admissions, le rechargement de
politique et les mutations de fabric, vérifie :

- la présence d'une `VerifiedPolicy`, les octets du document et de la signature,
  leur concordance avec la politique appliquée et le journal de révision tenu
  ouvert ;
- le journal de contrôle sain et son organisation ;
- les hubs présents, les ports clients effectivement attachés, leur type, VLAN,
  état activé/désactivé et liste MAC exacte ;
- les ports routeur effectivement présents dans le fabric et reconnus par le
  `RouterEngine`, avec leur VLAN, MAC et état ;
- pour une session observée : empreinte issue du transport mTLS correspondant
  au binding, génération non nulle, handle de fermeture et canal dont le worker
  n'est pas terminé, autorisation de l'identité et absence de révocation dans
  la politique signée courante ;
- l'absence de session hors des bindings recensés et la concordance du nombre
  de hubs avec le fabric.

`ports[].session` vaut `absent`, `pending` ou `admitted`. Une génération n'est
rendue que si une session est réellement observée. `admitted` décrit l'admission
du transport existant ; ce mot ne qualifie ni un provider activé, ni un tunnel
OS, ni du trafic. Les ports attachés restent observables sans session, et une
déconnexion ne les transforme pas en ports inexistants.

L'API du fabric n'énumère pas tous ses ports : cette collecte ne prouve donc pas
l'absence de ports additionnels inconnus. Elle n'est exhaustive ni pour tous
les providers de la machine, ni pour toutes ses organisations. Aucun droit
client signé n'est converti en route ou DNS possédé.

## Provenance, fraîcheur et refus

Une provenance aléatoire distingue chaque instance de source. L'epoch augmente
lorsqu'une nouvelle collecte observe un changement du digest de politique, de
l'epoch moteur, des hubs, des ports configurés ou des sessions/générations. Les
compteurs de trafic et l'heure de collecte ne modifient pas cet epoch. La
validité annoncée est limitée à cinq secondes et à l'expiration de politique ;
une régression de l'heure ou une collecte trop longue est refusée.

Cet epoch est un **numéro d'observation local**, pas un verrou ou une ancre
durable : il ne détecte pas un aller-retour entre deux collectes, ni un rollback
complet de machine. Il ne doit servir à aucune admission native. Une nouvelle
instance obtient une autre provenance. Le journal actuel conserve ses propres
limites d'ancrage externe.

La source refuse de produire un `ResourceSnapshot` global. Le planificateur
existant exige justement un inventaire exhaustif de toutes les ressources OS et
de tous les propriétaires, puis une réservation atomique avant effet. Ainsi,
une demande exacte avec session mTLS, grant signé et journal actuels atteint
la source réelle mais reste 503. L'événement JSON `provider_plan` ajoute le
champ borné `blocker` :

- `machine_ownership_unavailable` : inventaire moteur obtenu, propriété OS non
  attestée ;
- `engine_inventory_unavailable` : collecte moteur impossible/incohérente ;
- `resource_snapshot_rejected` ou `candidate_journal_unavailable` : étapes du
  chemin candidat, exercées actuellement avec l'autorité double des tests ;
- `null` : refus avant cette étape ou candidat du banc préparé.

Le journal de révision n'est jamais verrouillé récursivement pendant la
collecte. Le chemin candidat existant le revérifie avant et après l'écriture
durable. Les événements ne contiennent ni jeton, certificat DER, clé, motif,
route, DNS, ni génération brute. Le GET authentifié rend la génération pour la
corrélation avec la session ; elle n'est pas une autorisation.

## Pourquoi aucune activation n'est ouverte

Le contrat signé existant exige `routes` non vide et un droit L3 correspondant,
y compris pour un grant portant `layer: l2`
(`kvp-policy::validate_provider_grants`). Il ne permet donc pas actuellement
une autorisation L2 sans ressources L3. Modifier ce validateur serait hors du
périmètre d'écriture demandé. Inventer un grant vide ou déclarer les routes OS
complètes à partir des seuls ports virtuels serait incorrect.

Les prérequis restant absents sont l'inventaire global des providers, la
propriété des routes/DNS OS, leur réservation atomique et leur récupération
après crash, la fraîcheur continue de la chaîne de certificats/révocation et
l'ancrage indépendant des révisions. L'autorité globale de ressources n'a pas
été implémentée par ce lot. La connexion mTLS initiale et la liste de révocation
signée n'apportent pas à elles seules toutes ces garanties.

OpenVPN, WireGuard, IKEv2 et SSTP ne sont ni lancés ni déverrouillés. Aucun
`Connected` n'est créé. Aucun pilote, hyperviseur, réseau HOME.BZH ou chantier
10E n'est modifié. La documentation globale hors des deux répertoires autorisés
reste à intégrer par le responsable du pilote.

## Validation reproductible

Sous WSL Ubuntu 26.04, depuis la racine du worktree :

```sh
mkdir -p crates/kvp-server/target/authority-wsl/tmp
export CARGO_HOME=/mnt/c/Users/zhounsah/.cargo
export CARGO_TARGET_DIR="$PWD/crates/kvp-server/target/authority-wsl"
export TMPDIR="$CARGO_TARGET_DIR/tmp"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo fmt -p kvp-server --check
cargo test --locked --offline -p kvp-server
cargo clippy --locked --offline -p kvp-server --all-targets -- -D warnings
```

Le banc `status_plan_tests` utilise HTTP, QUIC et mTLS réels en loopback et une
politique éphémère Ed25519 avec journal réel. Il observe la source installée
avant/après admission, son epoch, les ports routeur et la génération exacte,
puis le refus d'une révision avancée avant application et le retrait des
sessions après révocation signée. Les altérations d'identité et de port sont
des injections de défaut explicites. Les candidats 200 de ce même banc restent
produits par son autorité double distincte.

Depuis Windows :

```powershell
python -m unittest discover -s server/control-api/Kermaria.ControlApi.IntegrationTests -p test_real_engine_plan_correlation.py
dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests -c Release
python server/control-api/Kermaria.ControlApi.IntegrationTests/real_engine_plan.py
```

Le dernier banc reconstruit les binaires de ce worktree, observe zéro session
puis l'admission réelle par la source installée, démarre l'API réelle et vérifie
le refus 503 avec `blocker: machine_ownership_unavailable`. Il ne simule pas
l'API ni l'inventaire ; ses certificats et politiques sont des fixtures. Le
nettoyage des processus conserve le superviseur `pidfd` existant. Ce banc ne
prouve aucun tunnel natif ni trafic OS.

## Résultats observés le 6 novembre 2026

| Vérification dans ce worktree | Résultat | Portée |
| --- | --- | --- |
| `cargo test --locked --offline -p kvp-server` sous WSL Rust 1.93.1 | Code 0, **33 tests réussis**, aucun échec ni ignoré | 13 bibliothèque, 2 double écoute, 2 approbation, 1 promotion, 15 processus ; inclut la source réelle et les défauts injectés explicitement distingués |
| `cargo fmt -p kvp-server --check` | Code 0 | Format des sources du serveur |
| `cargo clippy --locked --offline -p kvp-server --lib -- -D warnings` | Code 0 | Bibliothèque modifiée |
| Clippy strict `--all-targets` | Code 101 | Diagnostic `clippy::type_complexity` préexistant dans `src/bin/kvp-crl-host-lab.rs:89` ; ce fichier est identique à la base `c6f85dd` |
| Tests HTTP .NET Release | Code 0 | Suite existante sur API réelle et réponses moteur doubles |
| Régressions Python de corrélation | Code 0, **4 tests réussis** | Régression locale par données fournies |
| `real_engine_plan.py` sans navigateur | Code 0 | API et moteur réels, source installée, mTLS loopback, refus 503 avec motif exact et nettoyage `pidfd` confirmés |
| `git diff --check` | Code 0 | Aucun défaut d'espacement |

Les deux premières tentatives de compilation ont échoué avant les tests : cache
Cargo WSL par défaut incomplet, puis `/tmp` WSL saturé. La relance utilise le
cache Cargo Windows et un `target`/`TMPDIR` propre à ce worktree sur C:, sans
nettoyer les artefacts d'autres chantiers. Le banc API utilise désormais ce même
répertoire d'artefacts isolé. Aucun build Rust Windows ni banc navigateur de ce
lot n'a été exécuté. Les tests .NET tournent sur Windows ; les binaires Rust
du banc tournent sous WSL.
