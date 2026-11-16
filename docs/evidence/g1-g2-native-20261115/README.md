# G1/G2 — campagne native du 15–16 novembre 2026

Les paquets v1.0.0 sont construits et signés depuis **298ba3ffeb9c9b0baf1578a9adc56358c685e03d**. Le tunnel de données est fonctionnel sur le banc réel, mais **G2 n’est pas clôturé** : Windows 11 n’est pas présent sur le banc et le retrait de l’interface du contrôleur n’est pas confirmé dans le budget de 30 secondes après certaines fermetures. Les états indisponibles et les échecs restent conservés.

## Livrables

Le [release-set](release-set.json) contient les chemins locaux absolus, tailles, SHA-256, mesures et verdicts. Le client est un MSI x64 autonome ; le serveur est un ZIP x64 autonome avec `install/Install-EmptyServer.ps1`, pas un MSI. L’installation reste gardée par les reçus existants ; aucun reçu de production GREEN n’a été fabriqué et aucun installateur n’a été exécuté sur une machine cible.

| Livrable | SHA-256 |
|---|---|
| Client MSI 1.0.0 | `A434AB658788A3288723B98FC486475BD7FE98936E0230E6B5FB3522DC713586` |
| Serveur ZIP 1.0.0 | `A6AF5222253B05B9ED43B2D9AE80F8A97B59702356AC888AD3AA1079815C2824` |

Authenticode MSI valide ; CMS serveur et hashes de tous les fichiers vérifiés. La signature utilise le certificat de code existant explicitement autorisé par le propriétaire, PKI interne, clé non exportable ; elle n’est pas une qualification d’éditeur commercial public. AD CS sur SRV-22 a été lu, sans émission ni modification. Les scans avant signature trouvent zéro motif personnel connu parmi 1 110 fichiers client, un garde et 1 107 fichiers serveur ; ils ne certifient pas une neutralité sémantique universelle ni l’absence d’identité interne dans le certificat de signature. Aucune fixture PKI/VPN ou configuration métier n’entre dans les paquets.

## Preuve native et périmètre

Prévol : deux VMId exacts, NIC unique, MAC et SMBIOS vérifiés, switch `KVP-SPEED8` Private, chaînes de disques et checkpoints présents. Les **deux invités sont Windows Server 2025 Standard 10.0.26100 x64**, y compris la VM nommée CLIENT. Aucune qualification Windows 11 n’en est déduite.

Le harness non distribué appelle les vrais composants TLS/KVP3, Wintun, codec IP, supervision, configuration IP/DNS et backend de routes Windows. Le vrai moteur Rust vérifie la politique Ed25519 avant admission et relaie les données. Le banc comporte un pair hôte sur le contrôleur et un pair sur l’autre VM ; les données franchissent réellement le switch privé dans les deux sens. Ce n’est pas une simulation de trafic. Les captures et compteurs attestent aussi la jambe physique ; cela ne qualifie pas tout le parcours commercial GUI/SCM et son service de droits réseau.

Les PKI et signatures A/B/C sont des fixtures indépendantes, éphémères et explicitement LAB, sans usage d’une clé, politique ou journal historique. Les anciennes fixtures révoquées restent conservées sous ACL restreintes ; aucun checkpoint de révocation n’a été remis à zéro. Les secrets ne sont pas versionnés. Le serveur du banc utilise une clé PKCS#8 de fixture protégée ; les clés clientes CNG de fixture sont temporaires et leur suppression est observée. Il ne s’agit pas d’une qualification des identités AD CS de production.

Dernier passage des composants : [contrôleur](state-only-positive-Controller.json), [client](state-only-positive-Client.json).

| Initiateur | ICMP | RTT moyen | TCP écho intègre | Débit TCP observé | UDP |
|---|---|---:|---:|---:|---|
| Contrôleur → client | 20/20 | 1,15 ms | 1 048 576 octets, SHA-256 vérifié | 10,04 Mbit/s | 100/100 |
| Client → contrôleur | 20/20 | 0,30 ms | 1 048 576 octets, SHA-256 vérifié | 6,65 Mbit/s | 100/100 |

Ces mesures portent sur un transfert de 1 Mio et un écho, pas sur un benchmark de capacité. Un passage antérieur sous charge a perdu un datagramme sur 100 et est conservé dans `final-before-cleanup-Controller.json` ; aucun zéro-perte global n’est revendiqué. Les compteurs initiaux du fabric contiennent aussi des rejets de quota. G7 n’est pas qualifié.

Reconnexion après redémarrage du vrai moteur : nouvelles sessions à 3,60/3,44 s ; IP, DNS et routes hôtes explicites réappliqués à 9,34/8,92 s, même GUID possédé. [Déclencheur](state-only-reconnect-trigger.json), [contrôleur](state-only-reconnect-Controller.json), [client](state-only-reconnect-Client.json). L’orchestration est celle du harness ; boot, Always On et lifecycle du service commercial restent distincts.

[Capture Pktmon](traffic.pcapng), SHA-256 `55b37f7f6d00002c17eb3bc8af67d263937ac4abb9fc039175fc00a299a4a514` : 19 311 événements paquets, dont trafic IP interne ICMP/TCP/UDP dans les deux sens et TLS/TCP physique. [Analyse](packet-summary.json). Les événements Wintun IPv4 bruts étiquetés Ethernet par Pktmon sont décodés et comptés explicitement ; les comptes de capture ne sont pas un dénominateur de pertes ni un compte de paquets uniques.

## Sécurité et corrections

- TLS 1.3/mTLS/ALPN, chaîne/EKU/nom, certificat absent, révoqué, expiré ou non lié ; signature Ed25519 erronée, expiration, révocation signée, ancienne révision et portée : tests réels du moteur sur sockets et essais natifs, distingués par leurs fichiers. Le refus du client natif non lié est observé au transport, pas artificiellement attribué à KVP3.
- [Mauvaises politiques natives](native-invalid-policy.json), [rejeu natif](native-policy-replay.json), [révocation de politique](policy-revocation-Client.json), [CRL native](state-only-revocation-cleanup-Client.json). Aucun ancien signataire refusé n’a été appelé.
- Un nonce client non nul n’est pas un jeton serveur à usage unique : les tests vérifient liaison à la réponse, certificat et fraîcheur de session ; aucune protection globale fictive contre la réutilisation d’un challenge n’est annoncée.
- `PolicySource` distingue le dernier contenu observé de la politique vérifiée : restaurer exactement la bonne signature après un refus ne coupe plus les sessions. Rouge socket 10053 puis vert : `policy-noop-red.txt`, `policy-noop-green.txt` et [vert natif](native-noop-policy-green.json).
- La RX directe écarte une trame hors contrat sans masquer les fautes d’autorisation. Le teardown conserve les causes de session et de nettoyage et rend un nettoyage incertain terminal ; fermeture TLS avant routes, IP/DNS et interface.
- L’âge OS de route est exclu de la comparaison d’ownership ; métrique, prochain saut, interface et autres champs restent vérifiés. Échec natif conservé puis reconnexion avec une route âgée de plus de 300 secondes : `native-live-route-age.json`, `aged-route-reconnect-Controller.json`.
- Le retrait emploie une lecture IP Helper sans statistiques et vérifie identité/état, sans confondre `Down` et absence. API/ABI x64 vérifiées, mais ce changement n’a pas supprimé tous les délais du contrôleur. Références : [GetIfEntry2Ex](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2ex), [MIB_IF_ROW2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2), [WintunCloseAdapter](https://git.zx2c4.com/wintun/about/).

## Limite de clôture et restauration

La révocation ferme les pompes et le transport. Sur le client du banc, le dernier arrêt échoue uniquement pour le certificat révoqué puis retire les ressources. Sur le contrôleur, le dernier arrêt conserve aussi `Retrait de l’interface Wintun possédée non confirmé` dans les 30 secondes. **Cet échec n’est pas déclaré corrigé** : [contrôleur](state-only-revocation-cleanup-Controller.json), [client](state-only-revocation-cleanup-Client.json). Après sortie du processus, interfaces, PnP présent, IP, routes et DNS de campagne sont absents. Les diagnostics Wintun seuls passent trois cycles ; ils ne remplacent pas cette recette VPN.

Comparaison finale [IP/routes/DNS/services](bench-comparison.json) : identique aux deux états initiaux ; tâches, règles et listeners de campagne absents. Deux VM [remises Off](bench-final-off.json), même switch/NIC/checkpoints, aucune restauration de checkpoint. Aucune modification de SRV-25, du logiciel installé sur le PC utilisateur, de SoftEther, RRAS/IIS, des autorités ou clés VPN historiques, ni des autres VM. Les petits inputs privés de fixtures restent protégés et hors Git.

## Vérifications reproductibles

```powershell
cargo test --workspace --locked --offline
cargo test -p kvp-server --test ssl_tls_fabric --locked --offline
dotnet build windows/client/L3ActiveTransport.Tests/L3ActiveTransport.Tests.csproj -c Release --artifacts-path <dossier-projet> -warnaserror
python windows/msi/production-client/Test-MsiTables.py <MSI>
./server/production-edition/Verify-ProductionBundle.ps1 -Bundle <ZIP> -ExpectedCommit 298ba3ffeb9c9b0baf1578a9adc56358c685e03d -ExpectedSignerCertificateSha256 <empreinte-du-manifeste>
```

Rust : 214 PASS, 6 ignorés, exit 0. Le journal PowerShell conserve un défaut de décodage CLIXML sur le flux d’erreur Cargo ; ce défaut de collecte n’est pas présenté comme une erreur de test Rust. Les tests C# de RX, owned retirement, erreurs imbriquées, routes vieillies et sélection passent ; leurs doubles ne sont pas qualifiés de trafic natif. Les publications self-contained, audits pré-signature, tables MSI, Authenticode et CMS passent. La copie d’archive altérée est refusée. Les MSI/SCM install, upgrade, repair, uninstall et rollback n’ont pas été exécutés sur ces nouveaux paquets.

**Matrice : G1 LAB_NATIVE_PASS ; G2 PARTIAL ; packaging SOURCE_PASS ; production PRODUCTION_NO_GO.** La suite exige une VM Windows 11 isolée explicitement identifiée/autorisée, la résolution et requalification du retrait contrôleur, puis la recette des installateurs et une identité de signature adaptée à la distribution commerciale. Les reçus et politiques de production restent des décisions distinctes.

Nettoyage du build Rust temporaire refusé avant création du processus par la politique automatique (`blocked by policy`) ; aucune suppression ni nouvelle voie tentée. Voir [résultat exact](cleanup-result.json). Dernier MSI et preuves conservés.

Les copies de journaux texte sont normalisées en UTF-8/LF sans espaces finales. Les originaux restent dans le build ignoré ; leurs hashes bruts sont conservés dans `proof-index.json/rawLogSources`.
