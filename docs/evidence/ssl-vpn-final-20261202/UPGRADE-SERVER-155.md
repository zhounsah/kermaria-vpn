# Serveur SSL-P0 — prévol et montée LAB 1.0.54 → 1.0.55

**3 décembre 2026 — opération native sur le seul serveur P0, autorisée par le propriétaire.** Le MSI a retourné **0** ; les vérifications ciblées décrites ci-dessous ont été observées. Ceci n'est pas une qualification du trafic VPN, des refus VPN, de la coexistence IPsec ou du rollback. Ce document et le [reçu structuré expurgé](UPGRADE-SERVER-155.json) retranscrivent les observations du tour d'exécution ; ils ne sont pas les journaux bruts. Aucun nouveau contact VM n'a été effectué pour les rédiger.

## Cible, artefacts et prévol

| Contrôle | Résultat observé |
| --- | --- |
| Hôte et invité | `KERMARIA-SRV-01` ; VM `KVP-SSL-P0-SERVER`, GUID `fde67366-90b7-412e-a5ed-c056b5071df2`, invitée `KVP-P0-SERVER`. Garde du banc sur l'identité et les membres des deux commutateurs privés : transport `36845542-86df-429a-bedf-792474872bfa`, LAN `03978b61-ee8f-4785-9566-8b31a4205fbe`. |
| Version avant | 1.0.54, produit MSI `{747C007D-6137-4962-B84A-DF40A001D687}`. L'ancien MSI de recette interne a été relu avec SHA-256 `1D2B774034F3442A724ABA9650EC52AD27093E2F6B1E24BD15AAF1FFF300844C`. |
| Candidat | [MSI 1.0.55 LAB](../../../Releases/Serveur/1.0.55/LAB_ONLY/ssl-20261203-01/Kermaria-VPN-Server-1.0.55-x64-LAB-SSL.msi), SHA-256 `FD83C1D23A13CD7710E951657C84BBD0103B23BEF3FBC9B356EBC3BC0014B9E8`, source `e5530226d9f545b17cd8837a5fdb824de7d6b2b8`. [Provenance](../../../Releases/Serveur/1.0.55/LAB_ONLY/ssl-20261203-01/delivery-verification.json) et [inspection après signature/extraction](../../../Releases/Serveur/1.0.55/LAB_ONLY/ssl-20261203-01/msi-inspection.json). |
| Signature et révocation | À 03:55 UTC, les deux MSI locaux : Authenticode `Valid`, signataire `77931DA59EA5084AA8538C084B816C2CBFEEA034`, `X509Chain` réussi avec `Online` / `ExcludeRoot`, aucune erreur de chaîne signalée ; aucun horodatage observé. La copie invitée 1.0.55 a ensuite présenté le même hash et signataire, `Valid`, et une chaîne `Online` / `ExcludeRoot` réussie avant lancement. Ce résultat est daté et ne préjuge pas d'une vérification future. |
| État opérationnel | Prévol 03:57:04 UTC : 1 organisation / 1 hub configurés, zéro session effective observée ; politique appliquée, révision `5`, SHA-256 `678f0ee07667cc6e48d8432b9f48ac6071ad7c6f4f5d6b5674cd688f44f206d0`. Moteur et gestion `Running`, respectivement démarrage manuel et automatique. |
| Transaction et capacité | Rollback Windows Installer non désactivé dans les clés contrôlées ; aucun processus MSI ni clé `Installer\InProgress` observé au prévol ; aucun remplacement en attente identifié sous le répertoire serveur. `C:` : 63 865 581 568 octets libres au premier prévol, 63 571 546 112 avant lancement. Cela ne démontre pas l'absence de toute autre condition de redémarrage Windows. |
| Reçu | `confirmed-rights-application.json` : schéma `kermaria-confirmed-rights-application-v1`, révision `5`, résultat `applied`, SHA-256 `07E8928A3127AAE9433809724FB324FB9FA434EC1D64E31AC3EE92BCE2E239AF`. Seules ces métadonnées et l'empreinte sont retranscrites. |

Le prévol a été rejoué avant le lancement : périmètre et zéro session, politique, services, version, absence de MSI actif et de `InProgress`, politique de rollback, espace et empreinte du reçu. L'exécution a utilisé une copie invitée neuve, vérifiée et tenue ouverte contre écriture pendant la transaction. La condition LAB de nom d'ordinateur couvre installation et maintenance ; les contrôles d'identité Hyper-V restent nécessaires.

## Transaction et état après

- 04:04:21 UTC : intention d'installation enregistrée avec écriture durable, puis démarrage unique du processus MSI PID `3876`. À 04:06:47 UTC il était encore présent avec PID `4236` ; le moteur était alors arrêté. Aucun processus n'a été interrompu et aucune seconde installation n'a été lancée.
- Le processus lancé a ensuite retourné **0**. Produit déclaré après : 1.0.55, ProductCode `{E3E99A5A-C3B1-4237-9E56-B012D0F2B7AE}`. Diagnostics de l'opération `3eba6be3-b7f7-469b-8a38-ebc370d727b9` : `rebind-engine: ok` et `commit-engine-binding: ok`. Le reçu garde l'empreinte ci-dessus.
- À 04:09:25 UTC : moteur et gestion `Running` ; la seule organisation et le seul hub restent présents, zéro session effective, moteur observé en révision `5` au même hash, état `applied`, raison `engine_rights_match`. Une demande de configuration **sans authentification** a reçu HTTP `401` : c'est un refus de la console, pas une preuve de refus d'admission VPN.
- À 04:10:28 UTC : `api/Kermaria.ControlApi.exe` SHA-256 `6C47AF35F69F3B6E68AB14D4654F34C151CDA9C600A4CBBD84C9E6649E042B34` et `engine/kvp-server-production.exe` SHA-256 `647BF6D542D1FD193D5C13046FA4874ACE9AD17ABF29A10F35FC58AE1EDA90E6` concordent avec le manifeste 1.0.55 et leurs signatures sont `Valid` pour le signataire attendu. Ce relevé porte sur ces deux fichiers ; il ne revérifie pas les 2 394 fichiers installés.

Le processus MSI lancé a terminé avec code 0. Un contrôle indépendant à 04:08:18 UTC montrait encore un processus `msiexec` PID `4236` ; sa fin ou son état actuel n'ont pas été relevés. Il ne faut pas déduire de sa seule présence l'existence d'une transaction active. La fenêtre exclusive prise pour cette opération est **rendue par l'opérateur** après les derniers contrôles ; aucun état actuel supplémentaire n'est affirmé.

## Traces originales et reproduction des contrôles

Les originaux restent dans les stockages protégés du banc, sans copie de leur contenu ici :

| Trace | Emplacement | SHA-256 relevé |
| --- | --- | --- |
| Journal invité, dont intention, retour MSI et observations | `C:\Kermaria-P0-Staging\server155-8d37129545ac4aee8b3e69efc3278344\install-transaction.jsonl` | `FFDA22F99B52BEECDFF203E32593862C32481B8FFBE8EC9CAAE405EC9951939F` |
| Journal MSI invité | Même dossier, `msiexec-server155.log` | `ACA531B82FAAB472CBBF78D9518392388A3EE377F21FFDBEF2D78B058DD2D0E5` |
| Journal et copie de transfert hôte | `F:\KermariaVPN\VM\SSL-P0\Staging\server155-8d37129545ac4aee8b3e69efc3278344` sur SRV-01 | MSI copié : hash 1.0.55 ci-dessus ; hash du journal hôte non relevé. |

La lecture ultérieure des journaux invités relève du périmètre de banc autorisé, par une identité habilitée, et doit préserver leurs ACL ; les hashes permettent de vérifier l'identité des originaux. Les requêtes d'observation utilisées sont `GET /api/v1/configuration`, `GET /api/v1/administration/sessions` et `GET /api/v1/local-hub-accounts/ssl-p0-org/ssl-p0-hub/application`, après authentification normale ; seul le contrôle HTTP 401 est sans session. Une nouvelle observation peut différer et ne reproduit pas l'état historique.

Sans accès VM, depuis ce worktree, ces commandes relisent le candidat et l'ancien MSI ; `Get-AuthenticodeSignature` ne remplace pas à lui seul la vérification en ligne de la chaîne :

```powershell
$paths = @(
  'C:\Users\zhounsah\Documents\Dev\Kermaria VPN\Releases\Serveur\1.0.54\Recette-interne\Kermaria-VPN-Server-1.0.54-x64.msi',
  (Resolve-Path 'Releases/Serveur/1.0.55/LAB_ONLY/ssl-20261203-01/Kermaria-VPN-Server-1.0.55-x64-LAB-SSL.msi').Path
)
foreach ($path in $paths) {
  $sig = Get-AuthenticodeSignature -LiteralPath $path
  $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
  $chain.ChainPolicy.RevocationMode = 'Online'
  $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
  [pscustomobject]@{ File = [IO.Path]::GetFileName($path); Sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash; Signature = $sig.Status; Signer = $sig.SignerCertificate.Thumbprint; ChainOnline = $chain.Build($sig.SignerCertificate); ChainStatus = @($chain.ChainStatus.Status) }
}
```

## Limites

La branche de rollback n'a pas été exécutée : aucune preuve de retour effectif à 1.0.54 ou de restauration complète après échec. Aucun essai de trafic client, refus VPN, nouvelle authentification ou révocation n'a été réalisé dans ce lot ; aucune conclusion IPsec ou de coexistence générale. Les ACL effectives d'installation et maintenance ne sont pas établies par la comparaison des tables [WIX1059](WIX1059.md). Le répertoire `custody` précédemment refusé n'a pas été reconsulté ; aucun secret ou contenu de cet objet n'est reproduit. Aucun journal anti-rejeu ni ancrage de confiance n'a été réinitialisé ou restauré. Les checkpoints historiques n'ont pas été modifiés par cette opération.
