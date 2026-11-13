# OpenVPN : précontrôle de politique LAB_ONLY

Ce module autonome n'est pas raccordé à l'admission. Il extrait un champ
`tls_digest_sha256_0` au format hexadécimal séparé par `:` d'une liste de
variables **déclarées**, rejette les doublons et renvoie l'empreinte minuscule.
Il ne conserve pas les autres variables. Un appelant peut ensuite comparer cette
empreinte, CID/KID et une association indépendante organisation/session/certificat/
hub/port/route à une `VerifiedPolicy` issue de `kvp-policy`. La vérification
demande une période et une observation fraîches, une révision attendue identique,
le certificat exact, l'absence de révocation et un droit de route signé exact.
Les contraintes du modèle `kvp-policy` comprennent des règles L2 et autorisations
de routage qui sont validées lors de la création de `VerifiedPolicy`.

`Candidate` signifie uniquement que les données fournies concordent ; ce n'est
pas une admission, une session authentifiée, une application d'ACL, un état
connecté ni une preuve de trafic. Le contrôleur `kvp-openvpn` continue d'envoyer
`client-deny` même lorsqu'une empreinte est présente. Aucun `client-auth` n'est
généré ici.

## Pourquoi une admission positive reste impossible

- OpenVPN documente `tls_digest_sha256_0` et les notifications management
  après vérification du certificat. Mais le superviseur reste en `management-hold`,
  n'a pas été testé avec OpenVPN, ne vérifie pas son binaire ni sa configuration
  TLS/CRL et ne raccorde pas les variables au présent module. Des chaînes passées
  à `leaf_digest` n'attestent ni leur origine, ni une chaîne X.509 valide.
- L'association `session_id`/organisation/CID/KID/certificat est une entrée
  de l'appelant, non une autorité indépendante ; CID/KID peuvent être réutilisés.
  La fonction ne démontre pas l'unicité ni le cycle de vie de cette association.
- Une `VerifiedPolicy` prouve la vérification effectuée à sa construction, pas
  qu'elle est encore la politique courante. La révision attendue et l'horloge
  viennent de l'appelant. Le journal de `kvp-policy` ne résiste pas à toutes
  les restaurations de snapshot ni à un opérateur privilégié.
- Le droit de route est lié à des hubs, ports, voisins et règles L2 du routeur
  Kermaria. Ces données signées ne prouvent pas l'application d'une ACL ou d'une
  route au datapath OpenVPN TUN. Aucun mécanisme d'imposition ou de retrait ne
  raccorde les deux ; la révocation pendant une session n'est pas surveillée.
- Ce module ne vérifie pas la révocation PKI/CRL, les limites de sessions, la
  réconciliation après crash ni la fermeture confirmée du backend.

Tests : `cargo test --manifest-path crates/kvp-openvpn-policy/Cargo.toml
--locked --offline`. Ils utilisent des données et une clé de signature de test
éphémère et ne prouvent aucun fonctionnement natif ou interopérabilité.

Références :
- https://github.com/OpenVPN/openvpn/blob/master/doc/man-sections/tls-options.rst
- https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt
