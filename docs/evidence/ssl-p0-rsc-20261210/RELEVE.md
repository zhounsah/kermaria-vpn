# SSL P0 du 10 décembre 2026

## Relecture des cinq essais du 5 décembre

Les cinq reçus A/B/A ont été relus par SHA-256. Chaque passage livre 1 048 576 octets par sens et confirme l’intégrité au récepteur. L’aller est mesuré au pair et le retour au clone. Les relectures du pair confirment que son LSO IPv4 et IPv6 est actif. Moteur de référence `46DA0837…81E05`, politique r3, Npcap `1.10.7`. [Relecture des mesures et empreintes](relecture-aba-20261205.json)

| RSC IPv4 sur la carte LAN du pont | Passages | Aller Mbit/s | Retour Mbit/s | Indications retour de plus de 1 514 octets |
| --- | ---: | ---: | ---: | ---: |
| Actif, avant puis après restauration | 3 | 21,66–73,15 | 0,47–0,52 | 130–133 |
| Désactivé sur cette carte seule | 2 | 18,54–38,56 | 8,15–11,06 | 0 |

La contre-épreuve isole un levier sur le retour, sans gain établi à l’aller. `pcap_next_ex` présente ici une longueur capturée, une longueur indiquée et le tampon. Le pont ne reçoit pas les métadonnées NDIS nécessaires pour valider l’origine RSC d’une grande indication ou lui appliquer une resegmentation conforme. [Contrat de capture et d’attachement du 5 décembre](../ssl-p0-clone-install-20261202/p0-rsc-p2-diagnostic-20261205/CONTRAT-ATTACHEMENT-RSC.md)

## Diagnostic produit et option d’administration

Le pont signale `bridge_capture_oversized_rejected` au premier rejet de taille sur une capture ouverte pour un port actif. L’événement contient le contexte du port, sans octets de trame. Les trames plus courtes que 14 octets, tronquées ou plus grandes que 1 514 octets restent écartées avant lecture du tampon et avant remise au fabric. Les contrôles d’admission, de génération, de VLAN et d’ACL gardent leur parcours.

L’option à valider est une action administrative explicite sur le RSC IPv4 de la seule carte LAN dédiée déjà attribuée au pont. Prévoler GUID, MAC et rattachement privé, observer zéro session, consigner le réglage avant reprise du lien et relire l’état configuré et opérationnel après. Conserver RSC IPv6, RSS, LSO, checksums, bindings, transport et postes. La restauration relit l’identité et le réglage appliqué avant de restituer la valeur initiale. Un écart laisse la transaction en attente de réconciliation. Aucun réglage automatique dans le pont.

## Compilation et protections sur fixtures

La compilation part du commit de référence `0f295620e0b0a6baff5d0620014f126e170d9d0a` exporté dans un dossier isolé. Seul `crates/kvp-server/src/ethernet_bridge.rs` reçoit le patch. Le blob transport `a752e5ab9b801c678c68e5f0a5e91ec91fd565eb` est vérifié avant et après. Le hunk `d89ac16f` et le WIP P2 ne sont pas inclus. Le patch vérifié est épinglé à `BF496891827ACF84981FC7B30EFE9C81FD57FABB4BD391514B79FB0B2A4F87FE`. [Patch exportable](bridge-capture-oversize.patch)

- `cargo +stable-x86_64-pc-windows-gnu test --locked --offline -p kvp-server --lib` donne 79 PASS. Le test ajouté exerce les bornes, le refus d’une capture tronquée et le rejet d’une indication de 14 654 octets. La suite couvre aussi admission, VLAN, ACL et générations. [Journal unitaire](cargo-test-server.txt)
- Les suites `ssl_tls_fabric`, `ssl_tls_defaults` et `local_password_tls_loopback` donnent 14 PASS et un test ignoré qui exige l’export externe de la fixture premier VLAN. Les sockets bouclent sur `127.0.0.1`. Les refus de signature, rejeu, expiration et ACL passent. [Journal des suites ciblées](cargo-test-ssl-loopback.txt)
- Le build Windows GNU Release aboutit avec `rustc 1.99.1`. `kvp-server-production.exe`, 15 436 292 octets, SHA-256 `BE41BDE0E50A2940B21E37B5C43135521C6F61C84C2654E58A4C54382C1DB07C`. Candidat de diagnostic non signé et non déployé. [Reçu du build](build-receipt.json)

Le patch produit est intégré sur `main` dans `44011dd4`. Les journaux de ce dossier couvrent la compilation isolée de référence et les suites ciblées exécutées avant cette intégration. La suite intégrée, y compris l’export premier VLAN, est suivie par le superviseur.

Sur RDC-07, la DLL `C:\Windows\System32\Npcap\wpcap.dll` recherchée par le pont est absente. Un contrôle complémentaire hors ligne serait possible sur un Windows où Npcap est déjà autorisé et installé. Une fixture PCAP synthétique avec trames de 1 514 et 1 515 octets et capture tronquée permettrait de relire `caplen` et `len` via `pcap_open_offline`, sans ouvrir de carte. Il vérifierait l’interface de lecture Npcap. La coalescence RSC et le débit du pont restent des observations du banc isolé. [Relevé de RDC-07](poste-npcap.json)

## État natif le 10 décembre

Le prévol Carver à 09 h 52 min 31 s Paris observe SRV2 sur son réseau privé sans défaut IPv4. Ethernet 2, GUID `af25857c-c7a1-4f97-9054-9dd626accd4d`, MAC `00-15-5D-00-D4-88`, a son RSC IPv4 et IPv6 actif et opérationnel. L’éditeur répond avec la CRL n°5. Les deux services de SRV2 sont `Stopped/Manual` sur l’ancienne racine dont le signataire est échu. Le maintien signé de l’unité commune et son retour doivent être mis en service par le parcours habilité avant une recette comparative. Le clone et le pair sont restés éteints au prévol. Aucun nouveau transfert, aucune reprise de lien et aucun déploiement réalisés dans ce lot. Reçu Carver dans la racine officielle `docs/evidence/qualification-infra-20261210/srv2-preflight.json`, SHA-256 `278D1A4602551A41831B4E546468624D0AD16B76D7589F025BEB942C47AB56F4`.
