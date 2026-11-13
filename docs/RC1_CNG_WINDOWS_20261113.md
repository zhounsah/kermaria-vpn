# Identité TLS CNG du moteur Rust — RC1 / Speed8

## Choix et périmètre

Le moteur conserve le certificat serveur ECDSA existant de `LocalMachine/My`,
SHA-256 `0C8BACC480A5A45C9DBCF52F6335456BEB4947038C45BA7EC9900BCEDA99D37B`.
Le relevé natif du 13 novembre constate `ExportPolicy=None`, fournisseur
`Microsoft Software Key Storage Provider`. Aucune clé TLS n'est exportée,
aucune autorité ni identité TLS de remplacement n'est créée.

`rustls-cng` 0.7.1, dépendance Windows épinglée dans Cargo.lock, implémente le
contrat `SigningKey` de rustls 0.23. La sélection utilise l'empreinte SHA-256
exacte dans le magasin machine et compare également les octets DER publics
fournis au lanceur. La signature reste dans CNG, soumise aux ACL de la clé.
Aucun import PKCS#12, recherche par sujet ou repli PKCS#8 n'est effectué en
cas d'échec CNG. Les entrées PKCS#8 explicites restent disponibles pour les
bancs historiques.

Références primaires : [pont rustls CNG](https://github.com/rustls/rustls-cng),
[contrat SigningKey](https://docs.rs/rustls/0.23.46/rustls/sign/trait.SigningKey.html).
Il s'agit d'une intégration de bibliothèque, sans nouvelle primitive cryptographique.

## Révocation et protocole

La voie administrée CNG exige une CRL cliente et un fichier de listeners.
WebPKI conserve la validation de chaîne, d'usage client et de signature TLS.
Pour le client Windows existant sur le seul laboratoire, un opt-in
`KVPN_LAB_WINDOWS_ALPN=LAB_ONLY` utilise exclusivement `kermaria/3`, avec les
pairs IP isolés explicitement autorisés. Aucun repli de protocole après une
réponse ambiguë n'est ajouté. Les tickets et la reprise TLS sont désactivés.

L'admission de ce chemin Windows ajoute une vérification CryptoAPI avec
révocation de la chaîne hors racine : elle consomme les CRL Windows de base
et delta existantes, en plus de la CRL de base WebPKI. Le moteur CNG vérifie
également périodiquement les certificats de sa politique et ferme en cas
d'échec de chaîne/révocation. Ce contrôle ne modifie pas la confiance du
magasin. Le flux public de CRL et sa tâche de laboratoire existante restent
nécessaires ; une liste de base seule ne vaut pas contrôle de la delta.

## Retour arrière, perte de clé et rotation

Les configurations antérieures sont conservées sur le contrôleur sous ACL
SYSTEM/Administrateurs. Le retour arrière du lot rétablit configuration et
services ; il ne supprime ni ne réimporte la clé CNG. Le MSI client Speed8
0.8.4 reste la référence et aucune nouvelle version intégrée n'est revendiquée
par le seul build.

Il n'existe pas de sauvegarde exportable de cette clé. En cas de perte,
provisionner une nouvelle clé CNG non exportable et une CSR par la procédure
PKI existante, faire émettre le certificat par cette même PKI, puis faire
approuver les nouveaux pins et profils. La rotation exige les nouvelles
empreintes publiques et une recette mTLS ; elle n'est pas qualifiée par le
maintien de l'identité actuelle. Ne pas créer une CA de remplacement.

## Preuve

Le relevé public des deux identités, sans leurs clés, est dans
`lab/evidence/rc1-rust-speed8-20261113/public-trust.json`.
Le verdict intégré, les empreintes des binaires et les essais natifs sont
rapportés séparément dans `RC1_RUST_SPEED8_RESULTATS_20261113.md` ; la présence
d'un fournisseur CNG ou d'un listener prêt n'est pas une preuve de trafic.
