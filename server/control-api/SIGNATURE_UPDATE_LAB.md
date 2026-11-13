# Signature des métadonnées de mise à jour LAB_ONLY

`Kermaria.UpdateSigner` est un outil Windows local distinct de la console. Il exige `KVPN_LAB_UPDATE_SIGNER=LAB_ONLY` et une clé ECDSA P-256 accessible via un certificat du magasin `LocalMachine\My`, choisi par le SHA-256 de son certificat public. La clé privée n'est ni exportée ni transmise à la console. Provisionner cette clé et ses ACL sur une machine DEV autorisée ; aucune clé ou autorité n'est fournie ici. La clé de signature de métadonnées est distincte de la CA VPN et du certificat Authenticode LAB_ONLY utilisé pour signer le MSI.

Les commandes acceptent uniquement des chemins absolus en entrée et en sortie. Elles créent un nouveau fichier de sortie et refusent de remplacer un fichier existant. Aucun secret ne doit être passé en argument.

```powershell
$env:KVPN_LAB_UPDATE_SIGNER = 'LAB_ONLY'
Kermaria.UpdateSigner.exe public <SHA256_CERTIFICAT_P256> C:\LAB_ONLY\update-public.json
Kermaria.UpdateSigner.exe package <SHA256_CERTIFICAT_P256> C:\LAB_ONLY\candidate.msi C:\LAB_ONLY\package-signature.json
Kermaria.UpdateSigner.exe catalog <SHA256_CERTIFICAT_P256> org-lab C:\LAB_ONLY\catalog.json C:\LAB_ONLY\catalog-signed.json
Kermaria.UpdateSigner.exe policy <SHA256_CERTIFICAT_P256> org-lab C:\LAB_ONLY\machine-policy.json C:\LAB_ONLY\machine-policy-signed.json
```

`public` fournit la clé publique SPKI nécessaire à la configuration. `package` calcule le SHA-256, la taille et la signature ECDSA P-256/P1363 sur le condensat. Son résultat indique explicitement `authenticode: not_checked` : cette opération **ne valide pas Authenticode et ne publie pas le paquet**. Reporter les trois champs `size`, `sha256`, `signature` dans l'entrée du catalogue avec `version` MSI canonique, `sequence` et `revoked`. L'import serveur conserve le paquet en quarantaine.

`catalog` et `policy` signent les octets JSON d'entrée, puis vérifient leur structure, organisation, durée et signature avant d'écrire l'enveloppe. La forme des documents et les conditions de fraîcheur sont dans [CONTRAT_UPDATE_ADMIN_PROPOSE.md](CONTRAT_UPDATE_ADMIN_PROPOSE.md). L'opérateur importe les enveloppes signées et le MSI dans la console locale. Les clés de catalogue et de paquet configurées sur le serveur doivent correspondre respectivement aux signataires utilisés. L'approbation Authenticode, l'émission d'ordres et la qualification du client restent indispensables avant distribution.

Les tests utilisent des clés éphémères en mémoire et des fichiers fictifs. Ils vérifient les signatures et refusent notamment une organisation ou une courbe incorrecte ; le magasin de clés Windows et un MSI réellement signé n'ont pas été testés avec cet outil.
