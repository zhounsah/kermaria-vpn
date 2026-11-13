# Admission Windows par la politique Kermaria — tranche native LAB_ONLY

> **Remise du 6 novembre, OpenVPN en standby :** la liaison au service moteur
> est implémentée côté contrôleur dans `20707da`, avec revalidation du
> certificat/principal/session/génération et accusé de teardown corrélé.
> L'adaptateur mTLS réel reste absent ; `policy-v2-mtls` refuse avant tout
> effet. [Bilan local, essais et limites](BILAN_MTLS_BINDING_20261106.md).
> Aucune nouvelle preuve VPN native ni aucun `Connected` produit.

> **Actualisation — reprise `codex/s12-policy-v2-positive`, source `71fc372` :**
> le positif Windows policy-v2 a désormais un **PASS natif** : TLS 1.3/AES-GCM,
> TUN/L3 et ICMP 3/3 dans chaque sens à 20 et 45 s, exclusion concurrente,
> arrêt demandé, refus de rejeu et baselines restaurées. Le défaut démontré de
> comparaison entre l'epoch backend et l'UTC Rust est remplacé par une barrière
> causale unique sur le canal authentifié ; aucun seuil ±1 s ajouté.
> La révocation signée d'un tunnel actif est également **PASS natif** à l'essai
> 09 (banc `a02ec38`) : arrêt en 165/168 ms, refus fermé et retour aux baselines.
> L'échec de publication de l'essai 08 reste conservé et rejeté.
> Le négatif signature altérée 10 passe sur le même banc ; le contrôle final
> indépendant confirme les VM au repos et sans résidu actif de cette campagne.
> [Rapport, essais conservés et limites](POLICY_V2_POSITIVE_20261106.md).
> **Connected produit reste faux ; autorité mTLS moteur et propriété OS globale
> non raccordées.** Les sections suivantes conservent le jalon historique 01–04.

Base : `b977b3ef0042045e9159803106b246eedfe101a8`. Worktree distinct
`codex/s12-openvpn-product-authority`. Écritures limitées à `kvp-openvpn` et
`kvp-policy` ; les documents centraux et le pilote d'intégration restent inchangés.

## Choix fonctionnel et limites

Le contrôleur natif existant accepte un mode explicite `policy-v2`. Ce chemin
ne lit pas `grant.json` ni sa signature fixture. Il réutilise la vérification
Ed25519, les bindings de certificats, les ACL bidirectionnelles, la révocation
et le journal `RevisionStore` de `kvp-policy`. Le mode historique reste disponible
pour reproduire les anciennes preuves, sans repli automatique entre les modes.

La politique v2 peut maintenant porter `openvpn_tunnels`, facultatif et vide
par défaut. Chaque permission lie provider, hub, deux ports/certificats,
rôle DEV, hash du binaire et de la configuration, nonce, période de 90 s au
maximum et le seul sous-réseau connecté `10.253.125.0/30`. Elle exige les deux
bindings du même VLAN et les deux ACL. Elle n'autorise aucune route additionnelle,
aucun DNS ou bridge. Cette permission séparée évite de transformer un grant
de routage client en autorisation d'un sous-réseau directement connecté.
Une ancienne politique n'acquiert aucun droit OpenVPN implicite.

Le DER propre provient du PEM épinglé utilisé par le vrai OpenVPN ; le pair est
épinglé par la configuration signée reconstruite exactement. La possession des
clés et le handshake TLS 1.3 relèvent d'OpenVPN/OpenSSL, pas d'une réimplémentation
cryptographique. Cela ne fournit **pas une session mTLS du plan de contrôle
Kermaria**, sa génération, une identité utilisateur ni un enrôlement produit.
L'émetteur utilisé par le banc reste une fixture LAB, même si le vérificateur
est le vrai composant Kermaria. Aucun endpoint moteur, API ou WPF n'est raccordé.
**Connected produit reste faux et l'admission produit demeure NO-GO.**

## Revalidation et possession

`current-policy.json` est une enveloppe JSON stricte contenant les champs Base64
`document` et `signature`. Un seul fichier est ouvert/épinglé pendant chaque
lecture bornée. L'ancre publique est fournie séparément et épinglée jusqu'à
l'arrêt. Le contrôleur vérifie le document avant lancement, avant HOLD release,
pendant les lectures management et dans la boucle de surveillance. Tout document
absent, illisible, mal signé, ancien, révoqué ou modifiant la permission initiale
provoque un refus/arrêt. Un recul d'horloge observé refuse également. Le délai
monotone initial ne peut jamais être prolongé par une nouvelle politique.

L'actualisation est une publication locale atomique par l'opérateur du banc ;
**aucun service distant de révocation ni délai de livraison indépendant n'est
prouvé**. La permission initiale expire même si l'opérateur ne publie plus.
Un grant révoqué doit être retiré de `openvpn_tunnels` dans la nouvelle politique.
Un document révoquant un certificat tout en conservant son grant est invalide ;
il arrête également le tunnel sans avancer le journal.

Un mutex Windows nommé dans `Global` exclut les autres contrôleurs v2 sur la VM,
y compris entre sessions. Le journal est ouvert sans partage ; le nonce est
consommé durablement par création exclusive avant lancement. Un témoin `active`
persistant est créé et synchronisé avant CreateProcess ; seul le handle exact
est marqué pour suppression après récolte confirmée du Job. Crash, erreur de
lancement après armement ou teardown incertain laissent ce témoin : reprise
interdite, aucune réconciliation ou suppression automatique. Le Job possède le
backend et ses descendants ; le management est authentifié, corrélé au PID
natif, sans commande libre.

Ces contrôles excluent les contrôleurs de ce banc ; ils ne constituent pas une
réservation OS globale des interfaces/routes/ports contre un administrateur
ou un autre logiciel. Le journal et les nonces locaux ne résistent pas à une
restauration complète de la VM sans ancrage indépendant. ACL, provisioning et
propriété privilégiée restent des prérequis ; les permissions v2 sont LAB_ONLY.
Les ancres et signatures seules ne suffisent jamais à déclarer Connected.

## Compilation et contrôles locaux

Chaîne existante Windows GNU/LLVM-MinGW ; variables du processus seulement :

```powershell
$env:PATH = 'C:\Users\zhounsah\.cargo\bin;C:\Users\zhounsah\AppData\Local\Temp\kermaria-llvm-mingw\llvm-mingw-20261020-ucrt-x86_64\bin;' + $env:PATH
$env:RUSTFLAGS = '-C link-self-contained=yes'
cargo test --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-features
cargo test --locked --offline -p kvp-policy --target-dir crates/kvp-policy/target
cargo clippy --locked --offline --manifest-path crates/kvp-openvpn/Cargo.toml --all-targets --all-features -- -D warnings
cargo fmt --manifest-path crates/kvp-openvpn/Cargo.toml -- --check
cargo fmt --manifest-path crates/kvp-policy/Cargo.toml -p kvp-policy -- --check
```

La première compilation a échoué par absence des bibliothèques GCC avant ajout
du paramètre documenté `link-self-contained=yes` ; ce n'était pas un refus
plateforme. Tests politiques : 25 réussis (dont trois nouveaux groupes), signature,
identité exacte, ACL/VLAN, expiration, révocation, ancien document refusé après
réouverture réelle du journal et champs JSON ambigus. Tests OpenVPN : suite
Windows et mutex natif réussis ; ces tests ne prouvent pas un tunnel en VM.
Suite finale OpenVPN avec toutes les features : **89 réussis, 2 ignorés opt-in**.
Sans features : **33 réussis, 2 ignorés opt-in**.
Le test du propriétaire lance aussi un second processus Windows réel. Dans un
répertoire neuf de test, il utilise le vrai lecteur de politique, le journal,
les handles et les API Windows pour vérifier revalidation, révocation courante,
suppression du seul témoin détenu et conservation/refus de reprise après sortie
sans `complete()`. Signer et certificats de ce test restent des fixtures.
Les deux crates passent format et Clippy strict tous targets ; le diagnostic
Clippy préexistant `chunks_exact_to_as_chunks` du vérificateur a été corrigé
sans changer le découpage des ancres de 32 octets.

## Banc natif et retour arrière

`windows/Invoke-PolicyTunnelLab.ps1` conserve les cibles et le retour ciblé du
banc natif précédent : les deux VM DEV privées et TAP déjà installés, sans
installation de pilote, modification d'hyperviseur global ni phase 10E.
Avant mutation : identité VM/invité, switches Private, Secure Boot, checkpoints
par UUID exact, BitLocker, horloges, TAP déconnectés, absence de backend/port
occupé/routes de tunnel, forwarding et pare-feu. Les deux prévols complets
précèdent les nouveaux fichiers et règles.

Le journal et son secret sont préprovisionnés sous ACL utilisateur DEV/SYSTEM
dans `LOCALAPPDATA/KvpOpenVpnPolicyState`, puis conservés ; jamais réinitialisés.
Les secrets ne sont ni exportés ni journalisés. Les clés TLS et d'émetteur sont
éphémères dans les invités. Le banc publie une vraie politique v2 signée avec
les certificats réellement employés et contrôle le tunnel natif. Les scénarios
**implémentés** sont arrêt normal/concurrent/rejeu, révocation signée,
actualisation invalide, signature invalide et expiration. Leur disponibilité
dans le script ne signifie pas leur qualification ; les résultats ci-dessous
font foi.

Retour principal : arrêt management authentifié, récolte du Job, contrôle exact
des filtres avant retrait des règles du seul essai, TAP identifié/déconnecté,
aucune adresse TUN restante, restitution DHCP initial, retrait ciblé des nouvelles
clés/profils et comparaison des baselines. Un résidu ambigu est un échec sans
nettoyage déduit. Checkpoints de secours identifiés, sans restauration automatique
ni reboot ; sauvegardes externes et restaurabilité actuelle non prouvées.

## Résultats natifs du 6 novembre 2026

Chaque relevé JSON contient le commit source, les SHA-256 des deux EXE copiés
et vérifiés dans les invités, les deux prévols, captures natives et baselines.
Le contrôleur Rust exploite le vrai OpenVPN installé ; aucun faux backend dans
ces quatre essais. L'ancre, l'émetteur Ed25519 et les certificats TLS sont
éphémères et LAB, sans PKI de produit. Les MAC/VLAN du document v2 servent au
schéma de politique du banc ; ils ne prouvent pas une identité de miniport.

| Relevé | Source | Résultat observé |
|---|---|---|
| [Positive 01](evidence/windows-policy-positive-01.json) | `d28df9c` | Admission v2 des deux contrôleurs, serveur libère HOLD ; WPF refuse la collecte avant son ACK HOLD, pair arrêté. Aucun ICMP positif. Baseline serveur identique, WPF diffère par trois routes APIPA du TAP. |
| [Diagnostic 02](evidence/windows-policy-diagnostic-02.json) | `39f4d8c` | Refus serveur `invalid log chronology or flags`, WPF arrêté ensuite ; aucun trafic. Baseline serveur identique ; les trois routes APIPA ont disparu côté WPF, donc ce relevé diffère de son prévol mais correspond exactement au baseline initial 01. |
| [Chronologie 03](evidence/windows-policy-chronology-03.json) | `e86a9d3` | Les deux HOLD sont libérés ; serveur observe TLS 1.3 et état backend connecté, sans AES-GCM observé. WPF refuse `TLS session changed or unavailable` ; le pair s'arrête. Aucun marqueur combiné TLS/AES/état et aucun ICMP positif. Baselines identiques des deux côtés. |
| [Signature altérée 04](evidence/windows-policy-badsignature-04.json) | `e86a9d3` | **PASS négatif natif**, vérificateur hors ligne PASS : `PermissionDenied` des deux côtés, aucun HOLD libéré, zéro OpenVPN et baselines identiques. |

Les tentatives concurrentes de 01–03 interviennent après la sortie du premier
contrôleur : **elles ne prouvent pas l'exclusion pendant un tunnel actif**.
Les refus de rejeu sont présents après consommation de nonce, mais ne qualifient
pas un cycle positif. Révocation d'un tunnel actif, expiration v2 native,
maintien TLS/AES/état et trafic ne sont **pas acquis** sur ce chemin.
Les scénarios natifs de révocation/actualisation invalide n'ont pas été lancés,
car la preuve positive préalable échoue. La révocation du lecteur courant est
testée localement avec vraies API Windows et politique fixture.

Le contrôle de chronologie/session reste fermé ; aucun seuil n'a été élargi et
aucune notification ambiguë ignorée pour faire passer la recette. Le diagnostic
numérique ajouté n'a pas capturé un nouveau refus de chronologie en 03 ; sa
cause exacte n'est donc pas établie. Les flags et horodatages du management
ont été confrontés au [code officiel manage.c](https://github.com/OpenVPN/openvpn/blob/master/src/openvpn/manage.c)
et à [error.c](https://github.com/OpenVPN/openvpn/blob/master/src/openvpn/error.c),
sans conclure que cette seule inspection explique le comportement du MSI.

Pour les essais 03–04, EXE contrôleur
`303AE2439852F1DA41102CBEF93EFCCD19F00BBCA17435A6A05AE691FE462325`,
émetteur LAB
`3DE610AB5C51A9CE59B651BA133ABFFE77D07D17B69835A53F5CE0D2127E3043`.
Après ces essais, l'extraction privée de `open_state` pour tester la vraie
admission sur des fichiers temporaires et l'effacement du secret sur erreur de
taille ont été vérifiés localement ; cette dernière source n'est pas redéployée
dans les VM. Ne pas attribuer les relevés 01–04 à un binaire final non exécuté.

Prévol de chaque essai : VM serveur `c31f4734-7a60-4851-8925-a4c70175a0e1`,
WPF `f3449f28-bf6d-44e1-9041-d376dcfae087`, interfaces toutes sur switches
Private, Secure Boot actif, checkpoints exacts serveur
`90cdfe00-15ff-4113-8615-d5c66b6ace3b` et WPF
`7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d`. BitLocker WPF :
`ConversionStatus=1`, `ProtectionStatus=0` ; serveur : namespace CIM absent,
cmdlet et manage-bde indisponibles, **état inconnu**. Aucun paramètre de
protection, de disque ou de démarrage n'est changé ; sauvegardes externes et
restaurabilité actuelle des checkpoints restent non vérifiées.

Tous les relevés terminent avec zéro OpenVPN et aucune nouvelle clé TLS ou
d'émetteur restante. Les deux dernières recettes reviennent aux baselines
collectées ; comparaison cumulative de 01.Before à 04.After identique par rôle.
Aucune route APIPA n'a été supprimée manuellement. Le journal, son secret sous
ACL et les marqueurs de nonce consommés restent intentionnellement en invité.
Les exécutables, logs bruts et ancres publiques de banc peuvent rester dans
leurs répertoires privés ; les logs bruts ne sont pas exportés dans Git.
Le [contrôle final en lecture seule](evidence/windows-policy-final-state.json),
à 12:02 UTC, confirme les deux TAP déconnectés, aucun OpenVPN, témoin `active`,
règle pare-feu de cette campagne, adresse TUN ou route APIPA ; Secure Boot actif.
Le journal et son secret sont présents sans export de leur contenu. Le
vérificateur hors ligne rejette bien les trois relevés positifs incomplets et
accepte seulement le négatif natif 04.

**État livré : code Windows compilé et testé, admission LAB v2 partiellement
exercée nativement, refus de mauvaise signature acquis, tunnel positif de cette
branche non qualifié. Autorité de session indépendante et Connected produit
toujours NO-GO.** Le dépôt pilote d'intégration était propre à `b977b3e` au
départ ; au dernier contrôle il a avancé séparément à `91dd077`, propre, sans
intégration du commit fonctionnel de cette branche. Notre travail reste dans
son worktree distinct ; aucun changement pilote NDIS, production, hyperviseur global,
phase 10E, protections Windows, refus plateforme ou nettoyage `.build`.
