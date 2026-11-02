# Remise manuelle LAB_ONLY — recette QUIC synthétique A/B

Le 2 novembre 2026, l'administrateur a retenu le **provisionnement manuel avec SHA-256 vérifié dans chaque VM**. Le refus antérieur de transfert de `ca.der` n'a pas été retenté. Cette décision vise uniquement le serveur QUIC, l'hôte CRL et les clients synthétiques ; elle n'autorise pas la signature, l'installation ou le chargement du pilote NDIS. Aucun fichier n'a encore été transféré ou installé dans une VM dans cette campagne.

**Historique de préparation :** le dépôt manuel décrit ci-dessous a été remplacé par l'autorisation explicite ultérieure de transfert par l'agent. Le transfert borné, la recette inter-VM puis le nettoyage ont été effectués. [Preuve et état final](intervm-quic-20261102-a1/README.md). Ne pas réutiliser les fichiers de cette campagne après expiration de la politique.

## Source protégée sur RDC-07 et durée

Campagne `p10-synth-20261102-a1` : `C:\Users\zhounsah\AppData\Local\KermariaVPN\Phase10PolicySigning\p10-synth-20261102-a1`. Le dossier a une DACL protégée avec seulement `HOME\zhounsah` et `SYSTEM` en contrôle total ; les fichiers sensibles héritent de ces deux ACE. Le manifeste privé `manual-handoff-manifest.json` contient le nom, rôle, taille et SHA-256 de 25 fichiers de campagne et des trois EXE. Son SHA-256 final est `62FE210EF1BBA04C7B9E375C9CEBD2AA9AD91406FC60AE8FFCC106AB8B48FE2B`. Il contient des empreintes de fichiers privés, **aucun contenu de clé ou mot de passe**. Le manifeste et les fichiers privés ne doivent pas être commitées dans Git ni envoyés dans des journaux.

Les binaires de la branche intégrée sont : `%TEMP%\kvp-p10-integrated-target\release\kvp-server-lab.exe`, SHA-256 `62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9`, et `kvp-crl-host-lab.exe`, SHA-256 `112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312` ([compilation et essais locaux](server-integrated-build-8af0610.md)). Client `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-client-harness-win-x64-0cd203f\Phase10Client.exe`, SHA-256 `9400CB58D58733A115F48FA52293186DDF413F9BBEE305A8ACBFB486D72C0398` ([autotest](client-harness-republish-0cd203f.md)). Les trois EXE sont hors Git.

La politique Ed25519 révision 1 expire le **2026-11-02 23:08:06 UTC** (3 novembre 00:08:06, Paris). La CRL et les certificats serveur/client expirent le **2026-11-03 01:08:06 UTC** (02:08:06, Paris) ; la CA expire à 05:08:06 UTC. La signature de la CA sur les certificats et la CRL, et celle d'Ed25519 sur la politique, ont été vérifiées localement avec `cryptography` ; toutes les dates étaient valides au contrôle. **Ne pas utiliser cette campagne après la première échéance ; régénérer un RunId, les fichiers et les empreintes.** Le port QUIC prévu est UDP `4433`, le CDP HTTP TCP `18080`. Les MAC synthétiques sont A `02:00:00:00:00:01` et B `02:00:00:00:00:02` ; elles ne sont pas des MAC NDIS relevées.

## Fichiers à déposer manuellement, par rôle

| VM | Fichiers source de la campagne | EXE |
|---|---|---|
| `KVP-P10-SERVER` | `ca.der`, `server-a.der`, `server-a.key.der`, `server-b.der`, `server-b.key.der`, `ca.crl`, `crl-endpoints.json`, `policy.json`, `policy.sig`, `public.bin`, `journal-key.bin`, `policy-journal`, `control-journal`, `control-token.txt` | `kvp-server-lab.exe`, `kvp-crl-host-lab.exe` |
| `KVP-P10-NDIS-TEST-01` (A) | `ca.der`, `clientA.pfx` et son `clientA.pfx.password` ; `clientA.der` pour contrôle de hash si nécessaire | `Phase10Client.exe` |
| `KVP-P10-CLIENT-B` (B) | `ca.der`, `clientB.pfx` et son `clientB.pfx.password` ; `clientB.der` pour contrôle de hash si nécessaire | `Phase10Client.exe` |

**Ne pas déposer dans les VM** `policy-signing-private.der`, `server.der`, `server.key.der`, les clés DER brutes des clients ni les identités de l'autre client. Les deux PFX ont des mots de passe aléatoires distincts et ont passé un aller-retour local `PKCS#12` avec leur certificat attendu. Une ouverture supplémentaire sous Windows/.NET avec `EphemeralKeySet`, sans import dans un magasin, a vérifié `HasPrivateKey=true` et le SHA-256 DER attendu pour A et B ; elle ne prouve pas l'accès par le compte de service dans les VM. La lecture du mot de passe doit rester sur le poste/VM de l'administrateur et ne figurer ni dans la ligne de commande enregistrée, ni dans Git, ni dans les journaux. Les PFX et fichiers de mot de passe sont temporaires et protégés ; relever leurs SHA-256 par le manifeste privé, vérifier le contenu reçu et les supprimer de la VM selon la procédure de retour arrière après import réussi.

Empreintes publiques de la campagne pour contrôle indépendant :

| Fichier | SHA-256 |
|---|---|
| `ca.der` | `581CB957C82748802D4E484928C1E609F6841B94D4B28D578346DDD48CC9B16E` |
| `server-a.der` | `0228E1175975AB75E5971869CE8E32AB889ABFA81E237AC07BCE7227F61F6CE9` |
| `server-b.der` | `C36DBCDD52161FBE5BA7995CDF124D71F350C246B9F576035F2FDC8AA4931449` |
| `clientA.der` | `3FB17D300BCD60B6E3F87B7FCB851DE74B93BBC29605C0FAEA2272A0D1B9EFEA` |
| `clientB.der` | `E9873E0011EF4CE5C7ADF39DED092D9C2CE62F2B219041E57F7121491C2CB09C` |
| `clientA.pfx` | `61BA137B09814865FDDE4F0F4DD7D276750E8ADD6AABD6D3BBB63F299CF43C93` |
| `clientB.pfx` | `4363E29E279410559983CE82397D975A9DD977F6B4B71EC3D13CBF428E375A3E` |
| `ca.crl` | `028D237BAB5C100548C18621A049FCF55C7931A9A65960085D6549D6F1D1E255` |
| `crl-endpoints.json` | `13DE8120CAFE02CBA331558943DD5CFA22406C1557990E1F6D341466A99CDF7C` |
| `policy.json` | `516BFCA08E8DF7FB0EEFBE8716AC896201F0E395AFDA660460951F94FFEB7C1B` |
| `policy.sig` | `C9B3983E501DE0B3273EA6042A2901518F7D73CC700A92A569F4E20DA6142C3B` |
| `public.bin` | `5BBC44DE389286E08486A23ADEF6A755085B56E39042AE6AC626A5CFE43BA461` |

## Prévol et exécution manuels à consigner

1. Avant le dépôt, relever UUID Hyper-V, hostname, horloge, IP et attaches aux deux vSwitch `Private`, routes/forwarding, processus et ports existants, magasins de certificats, pare-feu, ACL et comptes. Utiliser la [base de référence](driver-baseline-2026-11-02.md) et le [contrôle réseau](control-plane-2026-11-02.md). La pose de fichiers et les imports dans les magasins doivent rester limités aux trois VM ; enregistrer les chemins et les SID effectifs. Ne pas modifier la production ni désactiver les protections.
2. Le serveur reçoit ses clés, la politique, le journal et la clé de journal sous un dossier privé aux ACL strictes ; le sous-dossier de l'hôte CRL contient **uniquement** `ca.crl` et `crl-endpoints.json`, sans clé. Contrôler absence de point de réanalyse, SHA-256 de chaque fichier reçu, signature/échéance CRL, validité des certificats et de la politique. Les deux écouteurs attendus sont exactement `198.18.10.1:4433` et `198.18.20.1:4433` (UDP), puis `198.18.10.1:18080` et `198.18.20.1:18080` (TCP CRL). Tout pare-feu à modifier nécessite une règle ciblée documentée et un état préalable ; la sélection du provisionnement manuel ne vaut pas autorisation implicite d'une ouverture réseau.
3. Dans A et B, importer manuellement la CA dans `LocalMachine/Root` et le **seul** PFX de son rôle dans `LocalMachine/My`, clé privée non exportable. Vérifier le certificat et sa clé sous l'identité qui exécutera `Phase10Client.exe`, les SHA-256 DER demandés par le client, la chaîne Windows `Online/CustomRootTrust`, le CDP de son segment et le délai du handshake. Ne pas recopier le mot de passe dans une variable ou un journal durable.
4. Configurer le serveur avec `KVPN_LAB_POLICY_ORGANIZATION=lab-org`, `KVPN_LAB_POLICY_STATE=<policy-journal>`, `KVPN_LAB_POLICY_JOURNAL_KEY=<journal-key.bin>`, `KVPN_LAB_ALLOWED_PEERS=198.18.10.2,198.18.20.2`, `KVPN_LAB_REQUIRE_CLIENT_CRL=LAB_ONLY`, `KVPN_LAB_CLIENT_CRL=<ca.crl>`. Pour le contrôle administratif audité : `KVPN_LAB_CONTROL_ORGANIZATION=lab-org`, `KVPN_LAB_CONTROL_JOURNAL=<control-journal>`, `KVPN_LAB_CONTROL_TOKEN` chargé depuis `control-token.txt` sans l'imprimer. Le serveur doit journaliser `client_crl_mode` avec `enforced=true`. Lancer avec les deux paires serveur distinctes selon [la commande du manifeste](../../interop/phase10-recette/MANIFESTE-LIVRAISON-LAB.md), PID, hash et sockets exacts observés. Le journal de politique anti-rejeu ne doit jamais être réinitialisé pour rejouer une ancienne révision.
5. Démarrer l'hôte CRL avec `--lab-only LAB_ONLY --public-dir <dossier-public> --sha256 028D237BAB5C100548C18621A049FCF55C7931A9A65960085D6549D6F1D1E255 --provisioning-authorization <référence de l'administrateur>`. Démarrer les deux clients avec les paramètres du [guide client](../../interop/phase10-client/README.md) : serveur `kvp-p10-server.lab.invalid`, ports `4433`, MAC/ports KVP3 A `02:00:00:00:00:01`/1 et B `02:00:00:00:00:02`/2, VLAN `10`, même run-id hexadécimal non nul, durées chevauchantes. L'administrateur conserve les sorties et SHA-256 sans secrets. Deux codes 0 et deux compteurs de réception positifs, corrélés aux journaux serveur, seraient une preuve synthétique inter-VM ; ils ne constitueraient pas une preuve NDIS.
6. Arrêter les PID du run et confirmer la disparition des quatre sockets ; relever le journal et les erreurs. Retirer **seulement** les certificats importés par leurs empreintes/StoreLocation relevés, les règles de pare-feu éventuellement créées par leurs noms/IDs exacts, les fichiers de ce run et les objets temporaires identifiés, puis comparer à l'inventaire préalable. Préserver les preuves et l'état du journal anti-rejeu pour audit ; aucun checkpoint n'est restauré sans autorisation distincte. Si la politique expire avant l'essai, arrêter et préparer une nouvelle campagne plutôt que modifier les dates ou réutiliser la signature.

À l'heure de rédaction, ce document décrit un paquet **local**, sans SHA-256 indépendant dans les VM ni session réelle entre elles.
