# Reprise Windows policy-v2 — 6 novembre 2026

Branche isolée `codex/s12-policy-v2-positive`, créée depuis le pilote propre
`c257eb12aeaf15193b90f310895ec363b44e5adf`. Écritures limitées à
`crates/kvp-openvpn/**` et `crates/kvp-policy/**`. Les documents centraux
`docs/ETAT_IMPLEMENTATION.md` et le backlog ne sont pas modifiés : la restriction
d'écriture de cette mission prime. Ce rapport porte l'état local de reprise.

## Périmètre et retour arrière

Deux VM DEV uniquement : serveur `c31f4734-7a60-4851-8925-a4c70175a0e1`
et WPF `f3449f28-bf6d-44e1-9041-d376dcfae087`. Le
[prévol initial en lecture seule](evidence/windows-policy-v2-preflight-20261106.json)
retrouve les commutateurs privés, Secure Boot actif, TAP déconnectés, zéro
OpenVPN, zéro route de tunnel et zéro témoin `active`. Les checkpoints de secours
restent serveur `90cdfe00-15ff-4113-8615-d5c66b6ace3b` et WPF
`7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d`.

BitLocker WPF : conversion `1`, protection `0`. BitLocker serveur : **inconnu**.
Cette campagne ne change ni démarrage, protection, disque, pilote ou hyperviseur.
La restaurabilité actuelle des checkpoints et les sauvegardes externes ne sont
pas démontrées. Le banc refait les deux prévols complets avant chaque mutation.
Retour principal : arrêt authentifié du processus détenu, récolte du Job,
suppression des seuls filtres vérifiés de l'essai, restauration du DHCP initial
du TAP, retrait des nouvelles clés et comparaison exacte de la baseline.
Journal, secret et nonces consommés sont conservés, sans nettoyage `.build`.

## Échecs conservés et diagnostic

Les quatre [essais historiques](PRODUCT_AUTHORITY.md) restent inchangés. Le
[vérificateur renforcé](evidence/windows-policy-v2-historical-verification.json)
rejette les trois positifs incomplets et accepte toujours le négatif natif de
signature altérée. L'[extrait historique borné](evidence/windows-policy-v2-historical-channel-diagnostic.json)
ne contient que types de message et horodatages TLS/AES. Le TLS WPF de 03 précède
d'une seconde le `release_epoch` du contrôleur ; la cause n'était pas établie.

Le commit diagnostic `ecb92ac` enregistre les valeurs numériques **avant** que le
refus efface les preuves. Il distingue horodatage antérieur à release, événement
futur, recul des logs, flags inconnus, mauvais format et doublon TLS/AES. Aucun
texte natif libre ni secret n'est exporté ; aucune condition d'admission n'est
assouplie par cette instrumentation.

| Essai | Source | Observation |
|---|---|---|
| [Transport 05](evidence/windows-policy-v2-transport-failure-05.json) | `ecb92ac` | Exécutables Debug trop volumineux pour l'objet WinRM, rejet avant exécution du script distant. Aucun quota changé ; build Release standard ensuite. |
| [Diagnostic 06](evidence/windows-policy-v2-diagnostic-06.json) | `ecb92ac` Release | Refus serveur : événement `1793967246`, observation `1793967245`, précédent `1793967245`, flags valides, ordre conservé. Le contrôleur est sorti à `12:14:05.563Z` après 744 ms ; le pair s'arrête ensuite. Baselines identiques des deux côtés, zéro backend et aucun ICMP après arrêt. Aucun tunnel positif revendiqué pour cet essai. |

Les [horodatages classifiés du journal 06](evidence/windows-policy-v2-diagnostic-06-log-timing.json)
confirment une ligne DHCP à `13:14:06` heure invitée locale alors que le
contrôleur est déjà sorti à `12:14:05.563Z`. Le décalage est désormais observé
nativement. Le [vrai exécutable signé](evidence/windows-policy-v2-engine-version.json)
annonce OpenVPN 2.7.8, révision `dc1f569087135894`, et correspond au hash épinglé.

Le [callback management de cette révision](https://github.com/OpenVPN/openvpn/blob/dc1f569087135894ac2703aeabd7a960ee9452d4/src/openvpn/manage.c)
actualise son horloge avant d'horodater un log. Le
[gettimeofday de compatibilité Windows](https://github.com/OpenVPN/openvpn/blob/dc1f569087135894ac2703aeabd7a960ee9452d4/src/compat/compat-gettimeofday.c)
ancre `time(NULL)` sur `GetTickCount`, dont les frontières de seconde peuvent
différer de l'UTC tronqué de Rust. L'utilisation effective de cette branche de
compilation dans le MSI n'a pas été instrumentée ; c'est un mécanisme source
compatible avec les observations, pas une mesure de son appel. Le défaut
démontré est la comparaison stricte de deux domaines temporels non corrélés.
Le correctif recherché lie la session à une barrière causale du même canal
authentifié et garde l'horloge Rust pour la politique et son échéance monotone.

Le contrat de collecte exige le processus neuf détenu dans son Job, l'image et
les dépendances épinglées, le PID TCP vérifié, l'authentification management et
HOLD observé. Les notifications `state on` et `log on` sont acquittées avant
l'unique commande de libération. Le log natif exact de cette commande fournit
l'ancre temporelle backend ; son ACK exact ouvre ensuite la phase de collecte.
Une négociation avant cette barrière/ACK ne fournit aucune preuve acceptable.
La [présence du log de barrière](evidence/windows-policy-v2-barrier-log-presence.json)
est confirmée dans les deux invités aux essais 03 et 06, sans modifier `verb 3`.

Les epochs backend servent à leur propre chronologie. Les réponses à `state`
sont des instantanés : elles doivent reproduire la dernière notification et
ne peuvent pas inventer une preuve de connexion. Avant la première notification,
un état initial historique reste seulement pending. Dans le code officiel,
`management_set_state` capture son epoch puis produit un écho log avant de mettre
la notification dans la file ; les chronologies LOG et STATE sont donc suivies
séparément. Une nouvelle négociation, un recul dans un de ces flux, une reprise,
une barrière répétée, une perte de canal ou un instantané incohérent ferme la
session. L'heure Rust conserve ses propres contrôles de recul, les échéances
absolues, la révocation et le bail signé. Il n'y a aucune fenêtre arbitraire
de tolérance entre les deux horloges.

Ce correctif est figé au commit `71fc372ac90cdf67579e32d6ca5e891b7f74b865`
avant les essais natifs suivants. Contrôleur Release : SHA-256
`51021D8D3535A22D61C010634A8A7FFC97A6C6C7F8AF8CEEB6A4AA5303E43031` ;
émetteur Release :
`576B816A47BD4188365D3856B2BF7C579FA307271EAC2733CDCE5BEC6AB33A2B`.

Le [contrôle indépendant après 06](evidence/windows-policy-v2-after-diagnostic-06.json)
retrouve TAP déconnectés, zéro processus, témoin actif, filtre de campagne,
adresse/route de tunnel, route par défaut ou interface en forwarding. Journaux
et secrets de journaux restent présents sans export de leur contenu.

## Résultats natifs du correctif

Tous les essais de cette section exécutent les deux binaires Release ci-dessus,
issus des sources Rust de `71fc372`. Chaque relevé contient les prévols renouvelés,
les empreintes vérifiées après copie, la politique et sa signature, les captures
OS et les snapshots de retour. `SourceRevision` désigne le commit du banc utilisé.
Les seuls changements non committés pendant les essais sont les documents et
relevés de la campagne. Le code Rust reste figé ; la correction PowerShell entre
08 et l'essai suivant est explicitée ci-dessous et committée avant déploiement.

| Essai | Résultat observé |
|---|---|
| [Positif 07](evidence/windows-policy-v2-positive-07.json) | **PASS natif et vérificateur**. TLS 1.3, AES-256-GCM et état backend corrélés sur chaque VM ; TUN/L3 `10.253.125.0/30`, routes exactes ; ICMP 3/3 serveur→WPF et 3/3 WPF→serveur à 20 et 45 s. Même contrôleur/backend aux deux captures. Refus concurrent `AlreadyExists` pendant que le propriétaire reste actif. Arrêt demandé, sortie 0 des deux contrôleurs, rejeu signé refusé, baselines identiques, aucun backend/témoin actif/route TUN et aucune réponse ICMP après arrêt. |
| [Révocation 08](evidence/windows-policy-v2-revoke-08.json) | **FAIL de publication, révocation non acquise**. Tunnel et ICMP 3/3 dans chaque sens à 20 s, puis `ArgumentException` du banc avant le relevé de publication. Arrêt demandé en finally, sorties 0 et baselines restaurées ; aucun résidu actif. |
| [Révocation 09](evidence/windows-policy-v2-revoke-09.json) | **PASS natif et vérificateur**, banc `a02ec38`, mêmes binaires Rust. TLS 1.3/AES-GCM/TUN/L3 et ICMP 3/3 dans les deux sens avant publication. Nouvelle politique signée révoquant les deux certificats et retirant les permissions de tunnel ; sortie `PermissionDenied` des deux contrôleurs en 165 ms serveur et 168 ms WPF. Aucun backend ni adresse TUN au relevé de sortie, aucun témoin actif/route/ICMP au retour, baselines identiques. |
| [Signature altérée 10](evidence/windows-policy-v2-badsignature-10.json) | **PASS négatif natif et vérificateur**, banc `a02ec38`. Refus `PermissionDenied` sur les deux VM, aucun HOLD libéré, zéro backend/témoin actif et baselines identiques. |

Le [test local synthétique Windows PowerShell 5.1](evidence/windows-policy-v2-atomic-publication-synthetic-test.json)
reproduit exactement `ArgumentException` avec `File.Replace(next, current,
$null)`, laissant le contenu initial intact. PowerShell transforme ici ce
paramètre string nul en chaîne vide. Le remplacement avec
`[System.Management.Automation.Language.NullString]::Value` réussit réellement
sur les fichiers synthétiques. Ce seul argument du banc est corrigé ; la
publication reste atomique et les refus/échéances du contrôleur sont inchangés.
Ce test de fichiers ne prouve pas une révocation native : l'essai 08 reste rejeté.
L'essai 09 confirme Windows PowerShell 5.1 dans les deux invités et qualifie
ensuite le chemin réel de publication et de révocation. Les temps ci-dessus
sont mesurés de l'appel de publication locale à la sortie du contrôleur, sur
l'horloge de chaque invité ; ce ne sont pas des délais de distribution distante.
La [corrélation indépendante du document et du bail](evidence/windows-policy-v2-revocation-correlation.json)
confirme la révision `1793968334 → 1793968335`, deux sujets révoqués, zéro
permission de tunnel restante et **53,403 s / 53,639 s de bail encore valide**
lors de la publication. L'arrêt n'est donc pas l'expiration du bail initial.
Le script de corrélation est exécuté avec succès sous PowerShell 7 et Windows
PowerShell 5.1 ; il conserve le type des dates JSON au lieu de repasser par du
texte dépendant des paramètres régionaux.

Le positif reproduit précisément la difficulté historique : côté WPF, la
barrière et le log TLS ont l'epoch backend `1793968061`, tandis que l'UTC Rust
au release vaut `1793968062`. Le log TLS suit bien la barrière et son ACK sur
le canal continu. L'ancien contrôle `TLS_epoch >= release_UTC` aurait refusé
ce même cas ; la nouvelle corrélation ne dépend pas d'une coïncidence de secondes.

Le management ne fournit pas ici un identifiant cryptographique indépendant
de session TLS. La preuve porte sur la première session du processus neuf
détenu/épinglé, avec canal authentifié continu et absence de renégociation,
corroborée par l'état OS et le trafic natif. La révocation testée par ce banc
consiste à publier localement une nouvelle enveloppe signée ; elle ne mesure
pas une distribution distante de politique ni une session du moteur produit.

## Contrôle final et vérification de la remise

Le [contrôle final en lecture seule](evidence/windows-policy-v2-final-state.json),
à 12:35:21 UTC serveur et 12:35:26 UTC WPF, retrouve les deux TAP déconnectés,
Secure Boot actif, aucun OpenVPN, témoin `active`, filtre de campagne, adresse
ou route TUN, route par défaut ou interface en forwarding. Journal et secret
restent présents ; leur contenu n'est pas exporté. BitLocker serveur reste
inconnu et les valeurs WPF restent conversion `1`, protection `0`.

La [vérification consolidée](evidence/windows-policy-v2-verification.json)
contient les SHA-256 des trois relevés qualifiés et leurs verdicts. Les échecs
01, 02, 03, 06 et 08 sont tous rejetés par le vérificateur. Les snapshots finaux
07, 09 et 10 sont également identiques au baseline initial 06 pour chaque VM ;
il n'y a pas de dérive cumulée dans les champs collectés. Les clés éphémères
TLS/émetteur ont été retirées par le retour ciblé ; les journaux, ancres publiques,
binaires privés de banc et nonces consommés peuvent rester dans les invités.

Depuis ce worktree, vérification hors ligne sans accès aux VM :

```powershell
./crates/kvp-openvpn/windows/Test-PolicyTunnelEvidence.ps1 -Path ./crates/kvp-openvpn/evidence/windows-policy-v2-positive-07.json
./crates/kvp-openvpn/windows/Test-PolicyTunnelEvidence.ps1 -Path ./crates/kvp-openvpn/evidence/windows-policy-v2-revoke-09.json
./crates/kvp-openvpn/windows/Test-PolicyTunnelEvidence.ps1 -Path ./crates/kvp-openvpn/evidence/windows-policy-v2-badsignature-10.json
./crates/kvp-openvpn/windows/Test-PolicyRevocationCorrelation.ps1 -Path ./crates/kvp-openvpn/evidence/windows-policy-v2-revoke-09.json
```

**GO LAB borné pour le tunnel Windows sous politique v2, son arrêt, son exclusion,
son rejeu refusé et sa révocation locale signée.** Expiration native v2 et
actualisation mal signée pendant un tunnel actif ne sont pas exécutées dans
cette campagne. Aucun pilote n'est modifié et aucune phase 10E n'est reprise.

## Validation locale initiale

Windows GNU/LLVM-MinGW existant, variables du processus seulement,
`RUSTFLAGS=-C link-self-contained=yes`. Sorties de compilation sous les `target`
des deux crates autorisées. Diagnostic : 90 tests OpenVPN réussis, deux opt-in
ignorés ; 25 tests policy réussis. Clippy strict tous targets et format des deux
crates réussis. Ces essais locaux utilisent notamment des fixtures et ne
constituent pas une preuve de tunnel. Les deux scripts PowerShell modifiés
passent l'analyse syntaxique ; les preuves historiques gardent leur verdict.

Correctif final : **98 tests OpenVPN réussis**, deux opt-in ignorés ; Clippy
strict tous targets/toutes features et format réussis. Les nouveaux cas couvrent
barrière/ACK absents, répétés ou anticipés, décalages d'époque backend,
négociations répétées, chronologies séparées, instantanés incohérents, recul de
l'heure d'autorité et délais absolus. Le
[banc synthétique du vérificateur](evidence/windows-policy-v2-verifier-synthetic-tests.json)
accepte un relevé artificiel conforme et rejette 16 mutations invalides.
**Ces 17 fixtures ne sont pas des preuves natives.** Le nouveau collecteur final
PowerShell est en lecture seule et son exécution après 06 est archivée.

**Connected produit reste faux** : ni session mTLS du moteur Kermaria ni
autorité OS globale n'est raccordée. L'émetteur et les certificats du banc sont
éphémères LAB_ONLY ; la signature est vérifiée par le vrai `kvp-policy` v2.
