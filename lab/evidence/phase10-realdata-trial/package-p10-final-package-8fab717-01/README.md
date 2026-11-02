# Phase 10 — paquet DATA_TRIAL non signé

Campagne `p10-final-package-8fab717-01` dans `KVP-WDK-BUILD-LAB`, à partir du build exact `p10-final-ndis-8fab717-01` de la source `8fab7177f9d5d9b2f3990ca14fbd1e9cb2b98830`. Le script `scripts/Invoke-CurrentTrialPackage-LAB.ps1` compare l'INF extrait de l'archive Git et le SYS Release au manifeste WDK avant de générer le catalogue. Les octets de l'archive Git sont utilisés pour l'empreinte de l'INF : le checkout Windows peut convertir LF en CRLF.

| Contrôle dans l'invité | Code |
|---|---:|
| `InfVerif /w /v` | 0, INF VALID |
| `Inf2Cat /nocat` | 0, aucune erreur ni avertissement |
| `Inf2Cat` | 0, catalogue généré, aucune erreur ni avertissement |

| Fichier | Octets | SHA-256 |
|---|---:|---|
| `KermariaVpnLabDataTrial.inf` | 1414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` |
| `KermariaVpnLabDataTrial.sys` | 45568 | `ED201A2A8310C5640D304FB51B03BE89E81E1F801B9EDD790A5D64CA3CF7C149` |
| `kermariavpnlabdatatrial.cat` | 1243 | `2B635936F70A5CA699A811B2D6BC08C44BCE1854826F76EC9B1EA02213CADA05` |

`summary.json` liste aussi les chemins, tailles, signatures et SHA-256 des journaux vérifiés dans l'invité et sur RDC-07. Les trois fichiers du paquet sont hors Git dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-final-package-8fab717-01\package`. Le SYS et le CAT sont `NotSigned`. Aucune signature, installation ni charge du pilote n'a eu lieu. La validité INF/catalogue ne prouve ni l'admission du lien ni le tunnel Windows. La VM B conserve Secure Boot actif et l'administrateur n'a pas d'accès Microsoft Hardware Developer Center ; aucune voie de chargement autorisée n'est établie pour ce paquet.
