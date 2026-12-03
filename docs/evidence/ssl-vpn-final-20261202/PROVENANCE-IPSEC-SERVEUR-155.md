# Provenance des intrants IPsec du MSI serveur SSL LAB 1.0.55

Le MSI serveur LAB SHA-256 `FD83C1D23A13CD7710E951657C84BBD0103B23BEF3FBC9B356EBC3BC0014B9E8` a été construit depuis le commit SSL `e5530226d9f545b17cd8837a5fdb824de7d6b2b8`. Ce commit ne décrit pas à lui seul tous ses intrants : les cinq fichiers suivants proviennent du worktree IPsec, sous `.build-ipsec-neutral-input-01`. Leur réutilisation est coordonnée et autorisée pour ce banc LAB isolé ; ils sont **non intégrés et non qualifiés**, sans droit de redistribution commerciale déduit.

| Intrant | SHA-256 avant intégration | SHA-256 dans le payload signé |
| --- | --- | --- |
| `Kermaria.SiteIpsec.exe` | `72B9C55548FDFBC96E9AEF2FE89919D64B405A10308AA438A5AE06D9652E132C` | identique |
| `swanctl.exe` | `FBCEAF5F6138C6CAA2D59FDFE6BB4822F14CCD629689687BC39333C1736B883A` | identique |
| `libcrypto-4-x64.dll` | `FF5BD426835ACF70A03E6FD8BB51B60441806BF228DE608CAF4355B57F0C2340` | `A767E2E0935363D5372DF5A4C1518E7F4EE8C90F8442861DFF6E3FDB5B5EF57` |
| `COPYING-strongSwan` | `8177F97513213526DF2CF6184D8FF986C675AFB514D4E68A404010521B880643` | identique |
| `LICENSE-OpenSSL` | `7D5450CB2D142651B8AFA315B5F238EFC805DAD827D91BA367D8516BC9D49E7A` | identique |

Les deux exécutables reconstruits ont une signature interne valide ; la DLL OpenSSL était non signée en entrée et sa **copie** a été signée dans le payload. Les cinq empreintes d'entrée ont été relues localement et correspondent à `siteToSiteRuntime.inputSha256` dans la provenance du MSI ; les empreintes de sortie sont celles du manifeste signé et de la comparaison des 2 394 associations ID/chemin/hash. Le paquet SSL a un audit LAB du payload signé à zéro résultat et n'est pas installé.

## Sources et limites

Selon le dossier IPsec et la confirmation de son responsable, `Kermaria.SiteIpsec.exe` est le `charon-svc` strongSwan reconstruit puis signé, et `swanctl.exe` provient de la même reconstruction `neutral-strongswan-20261202-02`, MinGW/UCRT, préfixe générique, `-O2 -g0`. Avant signature leurs empreintes respectives sont `5850878C50A651004A2505D858ECCDF5A51FAE7F786A2CC7CA965443D5068E32` et `BD318AED7DAFBEEA9B0AC908E591BD79CCCD11C79B2A4EA71935B112F382EB11`.

- Archive locale strongSwan 6.1.0 : `D9484EEA319481BDA86F992FA69CBDBDD9C0D6F8B9A4BD793A7DF45C0760D963` ; manifeste du snapshot de 8 334 fichiers compressé : `4E90CD5A99EE0AEB919BCD127778C6DC774977BBE22D780693466D224F655CBB` ; patch compressé : `8518085BE4B3994AD768773C08A3BF218ABA29CC1FAF1D212619FACDD8BBB188`. Ces quatre empreintes, incluant le paquet OpenSSL ci-dessous, ont été relues localement le 3 décembre. Les commits IPsec `2547c2d242d125f41f977c77636d9b2704d535da`, `88754f1c21c3cbc5ee6edf61a44d16fc321f738a`, `da41f664a41fe93fcffff784fba662829fea4dd0` et `67fa121c` portent respectivement script, preuves/patch, contrôles de symboles et complément d'archives ; ce ne sont pas des commits upstream attestant chacun des fichiers du snapshot.
- Paquet local `mingw-w64-ucrt-x86_64-openssl-4.1.0-1-any.pkg.tar.zst` : SHA-256 `E4B35719E68C9D27EC0C36B6F38A16970DD875554401EF35E14C6D35AD2A9429`. Le responsable IPsec rapporte que l'extraction en mémoire de la DLL et de la licence concorde avec les empreintes d'entrée ; sa signature `.sig` n'a pas été vérifiée indépendamment dans ce contrôle. La revue des licences et obligations de distribution reste ouverte.
- ZIP serveur de base : SHA-256 `BA9F85C326EFCB5234D0AF3BE11AD82068CFC0CF27909E1D564A54C3E25F1F06`, manifeste source `618d912a13cdcc016d5f0debfa2594676d47d25e`, signature CMS vérifiée par le constructeur. Le SHA du ZIP a été relu localement.

Le dossier IPsec rapporte une reconstruction réussie, une comparaison patch/snapshot, un audit LAB ciblé sur six fichiers sans résultat et des symboles WFP/VICI/socket observés statiquement. Ces résultats ne prouvent ni l'origine exacte de l'ancien binaire, ni l'initialisation WFP native, ni une négociation IKE ou un trafic. La fusion des chemins de build LAB SSL et IPsec sur `main` relève du superviseur et devra conserver les deux gardes ; aucun mélange ou promotion silencieuse n'est autorisé.
