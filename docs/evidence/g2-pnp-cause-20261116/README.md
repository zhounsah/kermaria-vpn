# G2 — cause et recette native du 16 novembre 2026

**Correctif source `362bcdec21b5dd71bb0a6def889eb80a8a6ee8d2` ; recette native bornée PASS sur les deux VM privées. Installation serveur vierge et démarrage idle PASS sur Server 2025. Aucune qualification Windows 11 ni production n’est déduite.**

## Cause reproductible et correction

Le délai précédent était un faux positif de l’observateur de retrait. Dans le vrai processus TLS encore vivant, après retour de `WintunCloseAdapter`, `ConvertInterfaceGuidToLuid` et `GetIfEntry2Ex` continuaient à fournir une ligne `Down`. Un processus indépendant constatait simultanément **`CM_Locate_DevNodeW(NORMAL)=13`, aucun adaptateur et aucune interface** : le périphérique PnP était déjà absent. [Preuve corrélée](live-failure-external-check.json), [traces de fermeture](baseline-reconnect-Controller.json). Conserver la DLL chargée et forcer un GC n’a pas supprimé cette métadonnée résiduelle ; ces expériences ne sont pas des correctifs retenus.

`WintunDevice` capture maintenant l’instance PnP présente à la création, par correspondance exacte du `NetCfgInstanceId` avec le GUID réellement retourné. La recherche refuse toute ambiguïté ou erreur inattendue. Après fermeture des handles, le retrait est confirmé sur **cette seule instance** : `0` signifie présente, `13` absente, tout autre résultat reste terminal. Une simple interface `Down` n’est jamais assimilée à une absence. Dans le harness non distribué, une métadonnée résiduelle n’est tolérée à la recréation que pour le GUID effectivement créé par ce processus et dont l’instance PnP a été positivement retirée.

## Recette sur le vrai TLS/Wintun

Prévol : VMId/MAC/SMBIOS exacts, NIC unique sur `KVP-SPEED8` Private, checkpoints et chaînes VHD présents. Les deux invités sont Server 2025 Standard 26100 x64. Le moteur TLS, le vérificateur Ed25519, le fabric, Wintun, les routes et DNS sont réels ; seuls les certificats et paramètres d’exploitation sont des fixtures indépendantes, protégées et non distribuées. Les anciennes fixtures révoquées restent conservées, sans remise à zéro.

| Mesure | Contrôleur | Client du banc |
|---|---:|---:|
| ICMP | 20/20 | 20/20 |
| RTT moyen | 1,05 ms | 0,10 ms |
| TCP écho intègre | 1 Mio SHA-256 vérifié | 1 Mio SHA-256 vérifié |
| Débit sur cet écho court | 5,04 Mbit/s | 9,46 Mbit/s |
| UDP | 100/100 | 100/100 |
| Réadmission après rupture | 3,40 s | 3,16 s |
| IP/routes/DNS remis en place | 9,14 s | 8,50 s |
| Arrêt des données après CRL révoquante | 0,366 s | 0,024 s |
| Retrait PnP confirmé après publication | **2,413 s** | **2,084 s** |

Les deux dernières fermetures sortent uniquement pour `CryptographicException: Certificat révoqué.` ; aucune erreur de nettoyage agrégée. Interfaces, PnP présent, IP, routes et DNS de campagne absents, clés CNG de fixture supprimées. [Résultat borné](bounded-revocation-result.json), [contrôleur](qualified-revocation-cleanup-Controller.json), [client](qualified-revocation-cleanup-Client.json). Les deux réadmissions emploient de nouveaux identifiants de session, le même GUID attribué et la même instance recréée. Les mesures de débit portent sur 1 Mio, sans qualification G7.

## Installation native du nouveau serveur

Le nouveau ZIP signé de source `362…` est transféré et vérifié dans l’invité : CMS/signataire épinglé/chaîne Code Signing Online valides, aucune modification du magasin de confiance. PowerShell 7.6.9 portable signé Microsoft est placé dans le dossier LAB ; aucune installation globale.

1. `Validate` natif : exit 0, aucune création de service, release ou donnée.
2. `Install` natif : exit 0, service `KermariaVpnServerManagement` créé **Manual/LocalSystem/Stopped** avec le chemin de release attendu. Aucun objet réseau.
3. Démarrage SCM réel : Running, écoute uniquement `127.0.0.1:18081`. L’API retourne `configured=false`, `administratorConfigured=false`, refus des données tant qu’une politique indépendante n’existe pas et aucun objet créé automatiquement ; `/api/v1/configuration` sans credential retourne **401**.
4. Deuxième invocation : refus du **helper LAB** avant l’installateur, service et PID inchangés. Ce n’est pas un test isolé de la garde interne.
5. Arrêt puis suppression du seul service nouvellement attribué : succès, écoute absente, ancien service inchangé. Les dossiers release et data sont conservés ; le dossier data était vide, donc aucune conservation de données métier existantes n’est qualifiée.

Preuves : `server-native-validate.json`, `server-native-install.json`, `server-native-start-idle.json`, `server-native-existing-refused.json`, `server-native-owned-rollback.json`. Le reçu est limité à `EMPTY_INSTALL_ONLY`, lié au hash exact, à la VM et à l’URL ; `dataAdmissionAuthorized=false`. Aucun reçu ou grant de production GREEN fabriqué. Upgrade, repair et lifecycle du MSI client restent hors preuve.

## Livrables et sortie

[Release-set exact](release-set.json), [validation des paquets](artifact-verification.json). MSI client x64 autonome, Authenticode valide ; ZIP serveur autonome, manifeste CMS et inventaire vérifiés. Les 264/105 empreintes source correspondent au commit propre du build. Signature de qualification par PKI interne existante explicitement autorisée ; éditeur commercial public non qualifié. Les fixtures restent exclues et les scans de motifs connus avant signature passent, sans certification sémantique universelle.

| Artefact | SHA-256 |
|---|---|
| MSI client 1.0.0 | `C28387097C34E58833F2B3A6C41C5E23A65F28E8A2021B297A0A496F46965B0D` |
| ZIP serveur 1.0.0 | `5354BE0F4DEE826EAAAC89D5A182A53BAAA0E350EA5E34013CD3803A0251B494` |

Réseau, DNS, routes et services initiaux identiques après retrait des seules ressources de campagne ; tâches, règles et listeners ajoutés absents. Deux VM remises **Off**, même switch et mêmes checkpoints, sans restauration destructive. Fichiers de release/données de l’installation conservés dans le LAB. Aucune autre VM, PC ou SRV-25/production modifié. Aucune tentative de suppression précédemment refusée n’a été relancée.

**Verdicts : SOURCE_PASS ; G1/G2 LAB_NATIVE_PASS dans ce périmètre Server 2025 ; installation serveur vierge LAB_NATIVE_PASS ; Windows 11 NOT_TESTED ; PRODUCTION_NO_GO.** La recette des autres OS, du MSI client, des upgrades et des politiques réelles ne résulte pas de ces essais.
