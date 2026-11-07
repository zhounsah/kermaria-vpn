# Candidate de mise à jour MSI RC2 LAB_ONLY — `0.1.3` (7 novembre 2026)

## Artefact

Le build WiX de la branche `codex/rc2-integration-20261107` accepte désormais un paramètre `-MsiVersion` canonique dans les bornes Windows Installer. Depuis le commit `837e7cdd9473565c40000abc9c169a46215ac8dd`, le build `0.1.3` et la signature avec le certificat de code LAB_ONLY existant ont réussi. Le client actuellement installé dans le clone reste `0.1.2` ; cette candidate a été préparée pour une future recette d'update, pas publiée.

Artefact local : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\delivery-upgrade-v2-signed-20261107\Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.3.msi` et `manifest.json` adjacent. SHA-256 du MSI signé : `4e94f4f10e651580fd6fddb42237a2a50be3278ec949918a808d79e0a5f575e1`, taille 182 288 384 octets. SHA-256 du manifeste helper : `aca31d7cba79ec0203c00f30c00a35124d82aef45de92d0232ae4433c30df1df`. Le manifeste porte `source_commit=837e7cd…` et `msi_product_version=0.1.3`. Le poste de build a indiqué `UnknownError` pour Authenticode avec le certificat signataire attendu ; le clone muni de l'ancre LAB_ONLY a indiqué `Valid`.

La base MSI porte `ProductVersion=0.1.3`, `ProductCode={D155A59C-A11A-4DEE-8956-18239F84808D}` et `UpgradeCode={C31B33D4-78D9-4AAB-9850-59D24D32BE28}`. Ce dernier est identique à celui de la famille MSI `0.1.2`. Les charges utiles applicatives correspondent au protocole d'ordre v2 ; la différence de code source depuis le MSI `0.1.2` installé est le paramétrage du script de build et sa documentation, pas une nouvelle fonction applicative.

## Contrôle natif sans installation

Le MSI et son manifeste ont été transférés vers `F:\KermariaVPN\Builds\RC2-UPGRADE-V2-0.1.3-20261107` sur l'hôte Hyper-V, puis vers `C:\LAB_ONLY\KVP-RC2-UPGRADE-V2-0.1.3-20261107` dans le clone `KVP-RC2-MSI-QUAL-CLONE-20261107` (UUID `a7dc1752-04e2-4854-9e35-e293e7ba4345`). Leur SHA-256 a été vérifié après chaque transfert. Les cartes du clone sont déconnectées.

Dans l'invité, Authenticode a rendu `Valid` pour le MSI `0.1.3`, avec le signataire LAB_ONLY attendu. Les propriétés MSI lues par Windows Installer ont concordé avec le manifeste et l'`UpgradeCode` attendu. Le produit installé était toujours `0.1.2` `{D98D16EB-4001-4C4E-B3A3-095022DA6BF0}` ; le `ProductCode` candidat n'était pas enregistré. `KermariaVpnUpdate` était `Running`, sans `update-config.json`. Aucun MSI n'a été exécuté ni publié par cette recette.

## Limites

Le manifeste n'est pas signé indépendamment et le certificat de code est LAB_ONLY auto-signé, sans horodatage. La vérification Authenticode positive est native sur le clone ; elle ne constitue pas une validation de confiance publique. La candidate n'a pas été déposée dans le magasin du serveur DEV, approuvée, publiée, téléchargée ou installée automatiquement. L'ancien refus `blocked by policy` visant une commande combinée de signature de métadonnées, dépôt et approbation n'a pas été rejoué ou reformulé. L'upgrade majeure `0.1.2` → `0.1.3` a été démontrée antérieurement avec une autre variante de test ; ce nouvel artefact précis reste à qualifier dans un cycle automatique autorisé. Aucun GO RC2 ni GO VPN natif n'en découle.
