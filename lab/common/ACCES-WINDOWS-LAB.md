# Accès administratifs Windows des bancs Kermaria VPN

La référence commune est `.lab-credentials/KvpLabAdmin.cred.xml` dans la racine officielle sur RDC‑07. DPAPI la lie au compte opérateur `HOME\zhounsah` et à RDC‑07. Le répertoire protège l’accès au fichier et Git ignore le dossier ainsi que les XML de credentials. Le coffre doit rester sur RDC‑07. Le helper prépare un `PSCredential` local qualifié par le nom Windows invité, à utiliser via la session opérateur WinRM et PowerShell Direct habituelles.

## Inventaire de transition

Le nom Hyper‑V et le GUID identifient la cible. Le statut indique la dernière observation ou la preuve manquante, sans essai d’authentification implicite.

| VM Hyper‑V / nom Windows | GUID | Compte historique et référence | Accès standard |
|---|---|---|---|
| KVP-SSL-P0-SERVER / KVP-P0-SERVER | `fde67366-90b7-412e-a5ed-c056b5071df2` | `KvpP0Admin`, coffre historique SSL `Server.cred.xml` | Enrôlement en attente d’un accès administrateur valide. L’ancien mot de passe a été refusé en console et par PowerShell Direct. |
| KVP-SSL-P0-CLIENT-CLONE / KVP-P0-CLONE1 | `371a79f4-724c-47d5-ba99-501df8ea3db9` | `KvpP0Admin`, coffre historique SSL du clone | Compte standard créé selon le banc SSL. Appartenance au groupe Administrateurs et nouvelle session à confirmer. |
| KVP-SSL-P0-PEER / KVP-P0-PEER | `af6eee36-b2de-4ea6-a02c-b0b7497f7280` | `KvpP0Admin`, coffre historique SSL `Peer.cred.xml` | Non vérifié. |
| KVP-IPSEC-S2S-NEW / KVP-S2S-NEW | `83c8f95f-f77e-49c6-b98c-545b728d9943` | `KvpIpsecAdmin`, coffre opérateur IPsec indépendant `Server.cred.xml` | Non vérifié. |
| KVP-IPSEC-S2S-DEV2 | `3f23e695-2ce7-467b-ac6c-1b7dedc6f2be` | Coffre opérateur historique de DEV2 | Compte commun vérifié en prévol le 3 décembre à 13:36 UTC. VM ensuite arrêtée pour le budget mémoire. Preuve IPsec au commit `68ab1794`. |
| VM clientes ou passerelles conservées comme preuves d’incident | Voir les reçus de chaque banc | Références historiques préservées | Exclues de la migration tant que leur état doit être conservé. |

Les scripts existants peuvent encore dépendre des références historiques. Réconcilier les appelants avant de déplacer ces références. Renseigner un nouveau GUID et ses contrôles d’isolation lorsqu’une nouvelle VM est admise. La référence commune est distincte des comptes VPN, secrets IPsec et clés privées.

## Enrôlement P0 après rétablissement de l’accès

Depuis RDC‑07, sous l’identité opérateur, choisir le dossier de preuves contenant le reçu de création du serveur, puis saisir un compte administrateur **local** déjà vérifié en console avec `Get-Credential`. Le script vérifie le GUID, l’isolation Hyper‑V, le nom invité, le compte et le jeton avant de créer `KvpLabAdmin`. Il vérifie ensuite un accès PowerShell Direct distinct avec le compte standard. En cas de refus, arrêter au premier échec. La présence d’un compte standard existant déclenche sa seule vérification, sans rotation.

```powershell
$bootstrap = Get-Credential -UserName 'KVP-P0-SERVER\<compte-administrateur-local-valide>'
.\lab\ssl-vpn-p0\Enroll-P0LabAdmin.ps1 -Role Server -EvidenceDirectory $preuvesP0 -AuthorizedBootstrapCredential $bootstrap
# Usage après observation de PowerShellDirect = Verified
.\lab\ssl-vpn-p0\Invoke-P0Guest.ps1 -Role Server -EvidenceDirectory $preuvesP0 -UseLabAdmin -ScriptBlock { $env:COMPUTERNAME }
```

Le compte historique reste actif. Le mot de passe commun passe en mémoire pendant l’enrôlement. Les scripts historiques de création de VM exigent un accès d’amorçage existant. Préparer l’accès d’installation autorisé pour une VM neuve, puis enrôler le compte commun depuis une session administrative valide. Conserver le secret commun hors des fichiers de réponse d’installation.

Le coffre a été relu avec succès sous l’identité opérateur après déplacement dans le projet, sans créer de nouveau secret. La création du compte et la connexion dans le serveur P0 restent en attente de la reprise d’accès.

## Rotation du 3 décembre autorisée par le propriétaire

La nouvelle phrase de passe est protégée par DPAPI dans `.lab-credentials/KvpLabAdmin.pending.cred.xml`. Pour une VM Windows LAB explicitement admise dans la migration, `Get-KvpLabGuestCredential -ComputerName <nom-invité> -Pending` prépare la référence candidate en mémoire sous l’identité opérateur sur RDC‑07. Le mode normal conserve la référence active pendant la transition. Sur chaque VM utilisée, garder une session administrateur légitime jusqu’à la vérification d’une nouvelle session avec le compte commun. Promouvoir la nouvelle référence après avoir confirmé les accès migrés et convenu du traitement des VM arrêtées ou conservées comme preuves.
