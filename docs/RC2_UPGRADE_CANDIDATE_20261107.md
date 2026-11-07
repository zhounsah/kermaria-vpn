# Candidate de mise à jour MSI RC2 LAB_ONLY — `0.1.3` (7 novembre 2026)

## Artefact

Le build WiX de la branche `codex/rc2-integration-20261107` accepte désormais un paramètre `-MsiVersion` canonique dans les bornes Windows Installer. Depuis le commit `837e7cdd9473565c40000abc9c169a46215ac8dd`, le build `0.1.3` et la signature avec le certificat de code LAB_ONLY existant ont réussi. Cette candidate a ensuite été installée **manuellement** sur le clone pour qualifier l'upgrade majeure ; elle n'est pas publiée par le serveur DEV.

Artefact local : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\delivery-upgrade-v2-signed-20261107\Kermaria-VPN-LAB-v0.1.0-rc.2-MSI-0.1.3.msi` et `manifest.json` adjacent. SHA-256 du MSI signé : `4e94f4f10e651580fd6fddb42237a2a50be3278ec949918a808d79e0a5f575e1`, taille 182 288 384 octets. SHA-256 du manifeste helper : `aca31d7cba79ec0203c00f30c00a35124d82aef45de92d0232ae4433c30df1df`. Le manifeste porte `source_commit=837e7cd…` et `msi_product_version=0.1.3`. Le poste de build a indiqué `UnknownError` pour Authenticode avec le certificat signataire attendu ; le clone muni de l'ancre LAB_ONLY a indiqué `Valid`.

La base MSI porte `ProductVersion=0.1.3`, `ProductCode={D155A59C-A11A-4DEE-8956-18239F84808D}` et `UpgradeCode={C31B33D4-78D9-4AAB-9850-59D24D32BE28}`. Ce dernier est identique à celui de la famille MSI `0.1.2`. Les charges utiles applicatives correspondent au protocole d'ordre v2 ; la différence de code source depuis le MSI `0.1.2` précédent est le paramétrage du script de build et sa documentation, pas une nouvelle fonction applicative.

## Contrôle natif sans installation

Le MSI et son manifeste ont été transférés vers `F:\KermariaVPN\Builds\RC2-UPGRADE-V2-0.1.3-20261107` sur l'hôte Hyper-V, puis vers `C:\LAB_ONLY\KVP-RC2-UPGRADE-V2-0.1.3-20261107` dans le clone `KVP-RC2-MSI-QUAL-CLONE-20261107` (UUID `a7dc1752-04e2-4854-9e35-e293e7ba4345`). Leur SHA-256 a été vérifié après chaque transfert. Les cartes du clone sont déconnectées.

Dans l'invité, Authenticode a rendu `Valid` pour le MSI `0.1.3`, avec le signataire LAB_ONLY attendu. Les propriétés MSI lues par Windows Installer ont concordé avec le manifeste et l'`UpgradeCode` attendu. Lors de ce contrôle préalable, le produit installé était encore `0.1.2` `{D98D16EB-4001-4C4E-B3A3-095022DA6BF0}` ; le `ProductCode` candidat n'était pas enregistré. `KermariaVpnUpdate` était `Running`, sans `update-config.json`. Aucune publication serveur n'a eu lieu.

## Mise à niveau native manuelle sur le clone

Le clone `a7dc1752-04e2-4854-9e35-e293e7ba4345` était `Running`, avec ses deux cartes déconnectées ; le checkpoint Hyper-V **Production** `PRE-RC2-UPGRADE-V2-013-20261107` a été créé à 05:39:24 (heure de Paris). Avant l'essai : seul `0.1.2` était enregistré, Authenticode du MSI candidat était `Valid`, le SHA-256 était celui du manifeste, l'agent était arrêté et aucun `msiexec` n'était actif. Les deux sentinelles fictives LAB_ONLY avaient chacune SHA-256 `57c7e2504ae906a95d6206faf9b31c25c35d93d31289bd6969305066e138b0ae` ; `update-config.json` était absent.

Une première invocation silencieuse de ce MSI précis a rendu `1603` avant toute modification : `CheckPrerequisites` a rendu `19` car l'updater était encore `Running`. Le journal est `C:\LAB_ONLY\KVP-RC2-UPGRADE-V2-0.1.3-20261107\major-upgrade-v2.log`. Le produit `0.1.2` et les sentinelles étaient inchangés après ce refus. Après arrêt propre de l'updater, la seconde invocation `/i ... /qn /norestart` a rendu `0`. Son journal `major-upgrade-v2-updater-stopped.log` montre `CheckPrerequisites` réussi, `RemoveExistingProducts` exécuté et `MainEngineThread is returning 0`.

Après installation, **seul** `0.1.3` `{D155A59C-A11A-4DEE-8956-18239F84808D}` est enregistré. Les SHA-256 des cinq exécutables installés (agent, CLI, WPF, updater, helper) et du manifeste helper sont égaux au manifeste de build. `KermariaVpnLabAgent` est `Stopped/Manual` ; `KermariaVpnUpdate` est `Auto`, SID `UNRESTRICTED`, deux reprises SCM à 60 secondes et remise à zéro à 86 400 secondes. Les deux sentinelles ont gardé leur empreinte. Le miniport présent reste `Kermaria VPN Ethernet LAB_ONLY` version `0.0.1.4`. L'updater a été redémarré manuellement après la pose et observé `Running` (PID `1496`), l'agent restant arrêté. Le checkpoint et les journaux sont conservés ; aucun retour au checkpoint n'a été exécuté.

## Limites

Le manifeste n'est pas signé indépendamment et le certificat de code est LAB_ONLY auto-signé, sans horodatage. La vérification Authenticode positive est native sur le clone ; elle ne constitue pas une validation de confiance publique. La candidate n'a pas été déposée dans le magasin du serveur DEV, approuvée, publiée, téléchargée ou installée automatiquement. L'ancien refus `blocked by policy` visant une commande combinée de signature de métadonnées, dépôt et approbation n'a pas été rejoué ou reformulé. Cette recette prouve la mise à niveau MSI manuelle de cet artefact précis et la préservation des deux sentinelles fictives ; elle ne prouve pas la préservation d'une identité réelle ni la réception d'un ordre, le téléchargement, la remontée d'un résultat ou le rollback automatique. Aucun GO RC2 ni GO VPN natif n'en découle.
