# Admission Windows par la politique Kermaria — tranche native LAB_ONLY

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
couvrent arrêt normal/concurrent/rejeu, révocation signée et actualisation
invalide ; le mode expiration reste disponible séparément.

Retour principal : arrêt management authentifié, récolte du Job, contrôle exact
des filtres avant retrait des règles du seul essai, TAP identifié/déconnecté,
aucune adresse TUN restante, restitution DHCP initial, retrait ciblé des nouvelles
clés/profils et comparaison des baselines. Un résidu ambigu est un échec sans
nettoyage déduit. Checkpoints de secours identifiés, sans restauration automatique
ni reboot ; sauvegardes externes et restaurabilité actuelle non prouvées.

Résultats de cette tranche native à compléter après exécution. Les preuves
historiques dans les autres rapports ne valent pas qualification du nouveau code.
