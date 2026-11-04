# Contrat commun Sprint 11.2 — L3, routes/DNS et adaptateurs LAB_ONLY

## Incrément 11.2.1 — contrat gelé sur `6d4c598`

- Source d'autorité : seuls les octets `policy.json` v2 vérifiés avec `policy.sig` Ed25519 et la clé publique de confiance, puis **effectivement chargés** par Rust, peuvent produire une autorisation L3. Un état `requested`, une configuration Web ou le manifeste machine ne peuvent pas créer de droits réseau.
- Dans `router`, la liste optionnelle `client_networks` (absente = aucun droit) contient des entrées `{hub_id,port_id,certificate_sha256,routes:[{prefix,next_hop}],dns:[{suffix,servers}]}`. L'empreinte est le SHA-256 hexadécimal minuscule du DER authentifié par mTLS. Préfixes IPv4 canoniques privés et distincts, jamais `/0` ; suffixes DNS explicites, serveurs IPv4 privés, listes bornées. Rust valide chaque entrée contre le binding signé, l'organisation, les interfaces L3 et les permis. Aucun champ client ne rend une route effective sans politique vérifiée.
- Rust expose en lecture seule la révision appliquée, son empreinte de politique et l'autorisation **filtrée** pour `(organization,hub_id,port_id,certificate_sha256)` ; une entrée absente, révoquée, expirée ou non appliquée rend un refus explicite. Cette lecture interne ne donne pas au navigateur un accès direct au moteur et ne transporte aucune clé privée.
- Windows construit `NetworkChangeSet` seulement à partir de cette autorisation et d'une source authentifiée de la révision signée, recoupée avec le profil machine, le certificat `LocalMachine\\My`, le miniport PnP, la génération de session et un ACK de connexion. La valeur du manifeste seule ne suffit pas. Si le transport de la preuve de révision effective vers la VM reste absent, le service échoue fermé et le sprint reste NO-GO ; il ne synthétise aucune autorisation locale.
- Une route ou règle NRPT n'est créée qu'après l'ACK de session et le contrôle d'identité. L'échec de l'application empêche `Connected` de signifier que le réseau demandé est prêt. Le journal précède l'effet OS, et seule une propriété démontrable permet la suppression ; propriété perdue après crash ou mutation concurrente = `Ambiguous`/quarantaine, jamais suppression par simple égalité des champs.

Ce contrat définit le format et les refus. Il ne déclare ni un canal QUIC de distribution ni une mutation DNS/route native déjà opérationnels ; ces points doivent être prouvés séparément.

Base Git : fin du Sprint 11.1. La phase 10E reste suspendue. Ce contrat amorce le lot E05+G04 puis D02 de la [feuille de route](ROADMAP_FONCTIONNELLE_APRES_MVP_20261104.md) sans prétendre clore le Sprint 11.1.

## Autorité et données

- Seule une révision de politique Ed25519 effectivement chargée par le moteur peut autoriser un hub L3, ses préfixes IPv4, ses ACL et ses ports. Une proposition Web ne configure jamais directement le routage moteur.
- Un `NetworkChangeSet` Windows porte `profileId`, `sessionGeneration`, `adapterIdentity` et les changements précis de routes IPv4 et DNS split tunnel. Il ne s'applique qu'après confirmation de session `Connected` par le service. La déconnexion, la perte de session et le redémarrage doivent pouvoir réconcilier puis annuler les changements dont ce service est propriétaire.
- Les routes sont des préfixes IPv4 explicites, avec passerelle/ifIndex liés au miniport sélectionné. Refuser `0.0.0.0/0`, les préfixes qui débordent le périmètre approuvé, les conflits non résolubles et tout changement d'interface physique de production. Les règles DNS sont limitées aux suffixes approuvés et aux serveurs désignés. Pas de DNS global implicite.
- L'application répétée d'un même `NetworkChangeSet` est idempotente. Le rollback enlève uniquement les objets encore identiques à ceux posés par le service, puis restaure exactement les valeurs préexistantes qu'il avait modifiées. Si une mutation externe empêche un rollback sûr, conserver la trace et exposer l'échec, sans annoncer `Disconnected` propre.
- Plusieurs adaptateurs exigent une identité PnP stable, MAC distincte et profil assigné sans ambiguïté. L'absence, le doublon ou le changement inattendu de miniport doit refuser la connexion. Aucun bridge physique ni VLAN de production.

## Preuves exigées

Tests négatifs tenant/ACL/politique pour L3, doublons et collisions d'adaptateurs, interruption entre application et commit du journal, application répétée, déconnexion et rollback partiel. Les tests sur doubles démontrent le comportement du code, pas les modifications réelles de la table de routage ou de DNS Windows. Pour déclarer GO : deux subnets privés isolés, trafic L3 Windows observé via le VPN, DNS split tunnel réellement observé et état OS exact après déconnexion, puis essai multi-miniports PnP et rollback. La campagne native 10E ne fait pas partie de ce sprint.
