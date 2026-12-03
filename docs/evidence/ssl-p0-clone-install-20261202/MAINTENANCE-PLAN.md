# Client MSI LAB — protocole de maintenance et rollback SCM

Statut au 2026-12-03 : **préparation seulement ; tous scénarios NOT RUN ou BLOCKED**. Aucun accès VM, installation ou commande de maintenance effectué pour ce document. Le clone n'est pas supposé disponible ni généralisé. La preuve de généralisation et la décision humaine déjà demandées restent nécessaires ; aucune instruction ici ne les remplace. Ce document prépare une recette future, sans l'autoriser ni l'exécuter.

## Références et limites

- [Préparation du clone et du MSI](PREPARATION.md) : identité, gardes, staging, journal et arrêt sur incertitude. Les scripts `CloneHostProbe.ps1`, `CloneGuestProbe.ps1`, `CloneStageStrictMsi.ps1` et `CloneInstallStrictMsi.ps1` servent au parcours d'installation décrit là ; **le dernier refuse un produit déjà présent et n'est pas un outil de réparation**. Ne pas le réutiliser comme tel ni déclarer sa vérification de 1 118 fichiers applicable à une réparation tant qu'elle n'a pas été rejouée et vérifiée pour celle-ci.
- MSI LAB strict retenu : `Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi`, SHA-256 `2BB4F3E05B295023343C0E0EA2BB859778A8D9CC36BE26002679552BAF513CB6`, signataire `77931DA59EA5084AA8538C084B816C2CBFEEA034`, ProductCode `{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}`, source déclarée `7a77a757eded55e27dfc8412449c6e7ca507c864`. Revalider ces données et la chaîne Online/ExcludeRoot sur le fichier réellement utilisé ; ce relevé historique n'est pas un prévol actuel. Ancien run `a7e0…` non retenu.
- Seule cible envisagée : GUID Hyper-V `371a79f4-724c-47d5-ba99-501df8ea3db9`, Windows `KVP-P0-CLONE1`. Le nom ne prouve pas le GUID ni la généralisation. La condition LAB doit s'appliquer également à la maintenance ; ne jamais installer sur une autre machine pour tester un refus.
- [Package.wxs](../../../windows/msi/production-client/Package.wxs) déclare `Stop="both"` et conditionne `StartServices` à `NOT Installed AND KERMARIA_ENABLE_CLIENT_ACCESS = 1`. Il s'agit d'un **risque de reprise SCM à observer**, pas d'une preuve qu'une réparation arrête ou laisse arrêtés les services. Le même fichier ordonne les actions de restauration RESET avec `Return="ignore"` : le code MSI seul ne prouve pas la restauration des données.
- Tests statiques existants : `python -B windows/msi/production-client/Test-MsiTables.py <MSI>` et `python -B lab/ssl-vpn-p0/Test-LabClientMsi.py <MSI> 1.0.17`. Ils ne prouvent pas le comportement SCM ni le rollback. `CloneReadOnlyArtifacts.ps1` contrôle aussi hash, signature, chaîne et tables en local ; son résultat reste distinct d'une recette native.

## Préconditions futures — arrêt si une seule est inconnue

1. Disposer d'une attestation humaine exploitable de généralisation, du SID distinct de la source, de l'absence de confiance transversale TPM/DPAPI, du hors-domaine, de Secure Boot/TPM, des droits opérateur et de l'identité GUID/nom. Appliquer les gardes de `PREPARATION.md`, sans contourner aucun refus. Le clone et son réseau doivent être explicitement disponibles pour l'opération ; aucune intervention sur l'ancienne VM.
2. Réserver une fenêtre sans autre écrivain, sans session VPN active et sans autre opération MSI ; relever la connectivité utile sans modifier réseau ou services. Installer le candidat uniquement par la procédure autorisée séparément, puis établir avant maintenance ProductCode, version, origine MSI et identité des composants. Installation non prouvée ou reboot en attente : **BLOCKED**.
3. Vérifier la signature Authenticode `Valid`, le signataire et la chaîne Online/ExcludeRoot, le hash, les conditions MSI et l'absence de désactivation du rollback, sans modifier la confiance ni la politique. Un contrôle des seules valeurs de registre ne prouve pas tous les effets Windows Installer. Protéger les copies et preuves ; aucune substitution manuelle de binaire ou ACL.
4. Préparer un dossier de preuve propre et protégé sur le clone et son reçu externe, un identifiant unique, des noms de journaux inexistants et les originaux vérifiés. Sauvegarder selon une procédure déjà habilitée et testée : profils, configuration, reçus, journaux et inventaires ; définir leur propriétaire, leur emplacement et leur méthode de vérification. Pas de copie en clair de secrets dans la preuve. Si restauration non démontrable ou risque d'écraser un état tiers : **BLOCKED**.
5. Relever les cinq services ci-dessous, leur présence et leur état réel. Ne pas les démarrer ni les arrêter pour fabriquer le préétat. Un second scénario avec service volontairement arrêté n'est envisageable que si cet état est déjà documenté ou si sa préparation est explicitement incluse dans l'autorisation future et dispose d'un retour arrière vérifié.

## Relevé SCM reproductible — avant, après et après rollback

Sous identité de maintenance habilitée, sur le clone déjà identifié, avec horodatage UTC et dossier de preuve neuf, relever exactement les noms suivants :

```
KermariaVpnClientService
KermariaVpnClientPolicy
KermariaVpnClientTrayManager
KermariaVpnClientTunnel
KermariaVpnClientUpdater
```

Pour **chaque** nom, inventorier présence/absence, `State`, `StartMode`, `StartName`, `PathName`, `ProcessId`, dépendances et dépendants, configuration de démarrage différé si présente, actions d'échec, type SID et descripteur de sécurité complet ; relever le code d'erreur d'une lecture manquante plutôt que l'interpréter comme un service absent. `Get-CimInstance Win32_Service` et `Get-Service` fournissent les premiers champs ; `sc.exe qc <nom>`, `sc.exe qfailure <nom>`, `sc.exe qsidtype <nom>` et `sc.exe sdshow <nom>` fournissent les données SCM complémentaires. Conserver les sorties brutes et codes de sortie, ainsi que l'UTC et l'identité d'observation, dans le dossier protégé. Les dépendances et la présence du cinquième service ne doivent pas être déduites d'une autre version.

Relever également inventaire et SHA-256 des fichiers installés comparés au manifeste du candidat, signatures, chemins et ACL/SDDL des fichiers concernés ; identité/version du produit et de ses composants MSI ; existence, empreintes et ACL des profils, `imported-profiles`, `service-runtime.json`, reçus, autorisations, journaux et sauvegardes. Inclure l'existence des répertoires `.msi-config-reset-*` et journaux `.msi-client-access-*` sans en publier le contenu. Respecter les protections de lecture et les reparse points ; une lecture refusée ou un inventaire incomplet bloque le verdict. Protéger les empreintes pouvant révéler des données sensibles par comparaison. Pour les journaux à écriture courante, comparer identité, ACL, existence et conservation du préfixe initial plutôt qu'exiger un hash final inchangé ; toute rotation ou suppression doit être expliquée et documentée.

Effectuer exactement le même relevé après chaque opération, sans redémarrage manuel préalable. Comparer **chaque service à son propre préétat** : actif, arrêté ou absent ; image, identité, dépendances, configuration et SDDL. Conserver aussi les codes MSI, l'état du processus installateur, les événements utiles et le journal MSI complet dans un emplacement protégé. Vérifier et expurger les copies destinées au partage : le journal verbeux peut contenir des propriétés sensibles. Ne pas exporter de mot de passe, token ou clé privée.

## Réparation standard

Sur le clone uniquement, après prévol complet et sauvegarde vérifiée, choisir soit l'assistant produit « Réparer », soit le mode silencieux équivalent à confirmer dans les tables MSI (`Reinstall=All`, `ReinstallMode=ecmus`). Exemple **non exécuté**, chemin de journal neuf et protégé à remplacer :

```
msiexec.exe /fecmus {C8C9B14F-A6A1-4D19-BEF0-63910750AB6F} /qn /norestart /L*v "<dossier-protege-neuf>\repair.log"
```

Ne passer ni secret ni propriété d'activation. Relever heure, identité opérateur, ligne exacte sans secrets, PID et code de sortie. Délai de surveillance : dix minutes ; si le processus n'a pas terminé, **ne pas le tuer, ne pas relancer**, relever son état et arrêter la recette. Code `3010`, redémarrage demandé, refus ou perte d'observation : état **BLOCKED/UNKNOWN**, pas de redémarrage automatique. Une réussite MSI n'est pas une preuve de reprise SCM.

**PASS réparation** seulement si code MSI confirmé, produit et fichiers attendus vérifiés, configurations/reçus/journaux conservés selon leurs contrats, et chaque état/configuration SCM correspond au préétat ou à un changement prévu par un contrat explicitement approuvé et observé. Un service arrêté alors qu'il était actif est une divergence à rapporter ; ne pas le démarrer pour masquer le résultat. Un service volontairement arrêté ne doit pas être jugé correct parce qu'il a été activé. Si la sémantique voulue de l'état final n'est pas établie, rapporter les faits et **PARTIAL**, sans inventer le contrat.

## Rollback et refus

| Cas | Précondition / méthode future | Critère et statut actuel |
|---|---|---|
| Échec après mutation et rollback MSI | Nécessite un point d'échec déterministe, sûr et observable **après** mutation, sans altérer package, trust, droits ou données tierces ; aucun moyen de ce type n'est établi ici. | **BLOCKED**. Une simple erreur avant mutation ne valide pas le rollback. Comparer état SCM et patrimoine au préétat, vérifier journal MSI et backups ; toute différence ou lecture manquante reste non restaurée/UNKNOWN. |
| Interruption ou délai sans résultat | Sur événement réel seulement ; relever PID, état installateur, journaux et snapshot sans intervention corrective automatique. | **NOT RUN**. Aucun rejeu, suppression ou restauration manuelle en état inconnu. |
| Garde nom LAB | Évaluer les conditions `ComputerName` et `Installed` sur doubles via `python -B lab/ssl-vpn-p0/Test-LabClientMsi.py --test-msi-evaluation <MSI>`, si le test et son environnement sont autorisés. | **NOT RUN ici**. Aucun essai d'installation sur autre machine ; le test de condition n'est pas une installation refusée nativement. |
| Hash, signature, chaîne, identité ou ACL divergents | Contrôles de prévol et fixtures des scripts existants. | **NOT RUN ici**. Refus avant `msiexec`, pas de changement de confiance ni de propriétaire. |
| Rollback désactivé / données à conserver ou RESET | Évaluer séparément les conditions MSI applicables à installation/upgrade et leurs refus sur fixture. | **NOT RUN ici**. `Installed OR ...` distingue la maintenance ; ne pas attribuer automatiquement le même refus à la réparation. |
| Upgrade / désinstallation | Exigent versions, préétat, sauvegardes et autorisation de recette adaptés ; ne pas les déclencher dans le scénario de réparation. | **NOT RUN**. Aucun résultat de réparation ne les valide. |

Une action de rollback déclarée `Return="ignore"` peut échouer sans que la seule lecture du code de sortie global suffise : inspecter les journaux protégés et comparer les données effectives. En cas de divergence, conserver les originaux et preuves, geler l'état et transmettre le blocage exact au propriétaire ; pas de modification arbitraire des ACL, de restauration en écrasant une divergence, ni de suppression de journal.

## Fiche de résultat à remplir après exécution autorisée

Date UTC ; opérateur/identité ; GUID et nom vérifiés ; preuve de généralisation et isolation ; commit/version/hash/signataire/chaîne ; identité/version MSI installé ; scénario et préconditions ; sources et hashes des sauvegardes ; état SCM et patrimoine avant/après ; commande sans secret ; PID, code MSI et journaux protégés ; preuve de rollback réel si applicable ; écarts et verdict **PASS / FAIL / PARTIAL / BLOCKED / NOT RUN**. La disponibilité du clone et tous les verdicts sont inconnus à la rédaction.
