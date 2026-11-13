# Reproduction de la preuve CRL après intégration — 2 novembre 2026

Branche `lab/p10-realdata-trial-01`, commit de code `231618d`. Sur RDC-07 Windows, `python lab/interop/tests/phase10_crl_windows_test.py` a rendu le code **0**. La sortie observée : première URL loopback disponible (0,490 s) ; deuxième URL disponible après refus immédiat de la première, avec une requête CRL observée (2,401 s) ; certificat serveur révoqué refusé ; CRL indisponible refusée avec `RevocationStatusUnknown,OfflineRevocation` ; MAC unicast locales et deux URL LAB_ONLY vérifiées. Ces durées incluent le lancement PowerShell et ne mesurent pas le handshake QUIC.

SHA-256 **des octets de la copie de travail effectivement exécutée** :

| Fichier | SHA-256 intégré |
|---|---|
| `phase10_guest_fixture.py` | `7A64C5373A3BF399C7E8CC7E6D475278C2A527D771FF63D4061D13F0BA5150DD` |
| `phase10_crl_windows_test.py` | `E219DD1F9FC680A0B2B8DFA721FB795CE7C3AD33AD4BDD7D24A64794ECA82FB8` |
| `phase10_chain_probe.ps1` | `8B9A1636CF081E905F8A1C407385A835AD29D8EFF844DB8D2B99D301E3D69D12` |
| `Phase10-PolicySigning-LAB.ps1` | `74055D5604C20525596E4ECFF8186BC4D05049FD3C9C43D11BBBC59218462F49` |
| `windows-chain-output.txt` | `C9345D93C00D1BE5497D682137968C47CBE868C9444AA0E282F75537BA2157CB` |

Les empreintes des deux scripts de test dans le [relevé du sous-agent](README.md) correspondent à son checkout avant cherry-pick ; les octets de ce checkout et de la copie intégrée diffèrent par fins de ligne. Le contenu Git du commit est conservé. Une empreinte de fichier source ne doit pas être substituée à l'empreinte de l'artefact réellement exécuté.

Ce contrôle n'a ouvert qu'un HTTP temporaire sur `127.0.0.1` et n'a pas utilisé les trois VM, les certificats de recette inter-VM, le pilote NDIS ou un tunnel. Les deux CDP de production de la fixture visent les adresses privées du serveur mais ne sont pas encore publiés. Aucune voie de transfert refusée n'a été retentée.
