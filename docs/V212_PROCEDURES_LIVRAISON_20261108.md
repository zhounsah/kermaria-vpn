# V2-12 — procédures des paquets qualifiés

## Périmètre de cette livraison

Cette livraison reproduit un démonstrateur sur les VM isolées déjà préparées. Les scripts API sont `LAB_ONLY` et bornés aux adresses V2-12. Elle n'autorise aucune opération sur SRV-25 original, RDC-07 hors fichiers de travail, SoftEther, OpenVPN, les VLAN/GPO ou les hyperviseurs de production. Computer Use reste arrêté. Les suppressions V2-11 refusées et les checkpoints destinés à les contourner restent exclus.

Racine locale des artefacts :

```powershell
$run = 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-12-active'
```

Le manifeste de livraison final et sa signature CMS détachée se trouvent dans `livraison-v212`. Il référence les paquets existants par chemins relatifs à cette racine ; les anciennes versions et leurs preuves restent conservées.

## Contenu retenu

| Paquet | Fonction et qualification |
|---|---|
| `client-final-0.2.4/Kermaria-VPN-Client-L3-Active-Candidate-0.2.4.msi` | A signé utilisé comme source propre de la dernière mise à jour. Référence de qualification. |
| `client-final-0.2.6/Kermaria-VPN-Client-L3-Active-Candidate-0.2.6.msi` | B final signé : interface Wintun stable, agent, interface cliente, updater et helper MSI autonomes. Installé automatiquement depuis A, puis qualifié en désinstallation/réinstallation et après reboot. |
| `server-final-ps51-fixed.zip` | Relais QUIC Windows, scripts signés d'installation/désinstallation et manifeste. Installation, retrait avec données conservées et réinstallation qualifiés. |
| `server-distribution-final-clean.zip` | API/console HTTPS-mTLS autonome, sources propres, binaires et scripts signés, manifeste des fichiers. Déployé sur la VM serveur et vérifié après reboot. |

Le signataire de laboratoire a l'empreinte `77931DA59EA5084AA8538C084B816C2CBFEEA034`. Le certificat public livré n'est pas une autorisation de l'ajouter à la confiance d'une machine de production. Les configurations, jetons, clés privées et mots de passe de provisionnement sont séparés des paquets.

La version **0.2.5 est révoquée** dans le catalogue signé suivant son échec de packaging. Ne pas la choisir comme paquet livrable. Son résultat historique `installed` correspond à la réparation explicite attestée, puis elle a été retirée du poste avant le cycle propre A→B final.

## Vérifier la livraison avant usage

Lire le manifeste final, contrôler les SHA-256 des paquets et vérifier sa signature CMS détachée sur les octets exacts du manifeste. Exemple en lecture seule :

```powershell
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$manifest = Join-Path $run 'livraison-v212/manifest.json'
$signature = Join-Path $run 'livraison-v212/manifest.p7s'
$content = [Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifest))
$cms = [Security.Cryptography.Pkcs.SignedCms]::new($content, $true)
$cms.Decode([IO.File]::ReadAllBytes($signature))
$cms.CheckSignature($true)
$cms.SignerInfos[0].Certificate.Thumbprint
```

Cette vérification cryptographique exige aussi de comparer le signataire à l'empreinte approuvée ; elle n'établit pas à elle seule une confiance de distribution publique. La signature de livraison n'a pas d'horodatage de confiance. Contrôler également `Get-AuthenticodeSignature` sur les MSI et les exécutables/scripts détenus par Kermaria, sur la machine cible avec sa politique de confiance approuvée.

Les versions de fichiers des composants doivent rester croissantes. Le client B porte `FileVersion=1.0.2.6`, `ProductVersion=0.2.6+commit` et une identité d'assembly stable. Ne pas revenir aux versions de fichiers `0.2.5.0` du candidat rejeté. La version qui fait foi pour l'inventaire du produit est la ProductVersion Windows Installer.

## Installer et administrer le serveur de laboratoire

1. Décompresser les paquets dans un nouveau dossier de staging protégé de la VM autorisée et vérifier tous les fichiers des manifestes, les signataires et les empreintes. Ne pas placer les identités privées dans un répertoire public ou dans le paquet distribué.
2. Pour le relais, fournir un provisionnement protégé et validé, puis utiliser `Install.ps1` avec `ProvisioningDirectory`, l'empreinte SHA-256 approuvée de la clé de politique et le thumbprint du signataire. Le service est créé en automatique ; le premier démarrage reste explicite après contrôle. Sur une réinstallation avec données conservées, utiliser `-ReuseExistingData` : il ne faut pas réinitialiser les identités ni le journal anti-rejeu.
3. Pour l'API, utiliser le prévol puis `Install-IsolatedServer.ps1` avec son bundle, les deux fichiers de configuration protégés et l'UUID SMBIOS attendu. Le service est créé en automatique. Les prévols de cette version visent l'administration loopback 5090 et le listener machine 5443 du laboratoire ; ce n'est pas encore un installateur générique de production.
4. L'instance qualifiée existante conserve sa configuration dans `C:\ProgramData\KermariaVPN\V212UpdateLabKvpV12`, son magasin de versions et ses identités en dehors du programme. Le service historique sur 5088 est distinct. Ne pas rejouer un installateur neuf sur des racines déjà occupées.
5. Pour arrêter ou retirer le relais, établir une fenêtre et déconnecter proprement les clients. Le nouveau désinstallateur vérifie la propriété, le manifeste, les signatures, la configuration, les droits et les chemins avant tout effet. Par défaut il conserve les données. `-RemoveData` n'a pas été utilisé dans cette campagne. Une ancienne pose modifiée dont le manifeste diverge doit être conservée et migrée de façon ciblée ; ne pas éditer son manifeste pour forcer un retrait.

## Installer A et préparer l'updater

Sur le poste Windows 11 de laboratoire, installer le MSI A signé. Les profils, la confiance PKI, l'identité mTLS updater non exportable et les journaux de l'updater doivent être provisionnés par la voie autorisée, puis l'enrôlement approuvé pour l'organisation et le poste exacts. Le parcours de cette campagne réutilise les identités préexistantes ; il ne qualifie pas un bootstrap PKI sur une machine vierge.

L'updater actif lit ses paramètres protégés sous `%ProgramData%\KermariaVPN\ActiveUpdate`. Les clés de validation sont publiques ; la clé mTLS demeure dans le magasin machine. Le profil VPN est séparé sous `%ProgramData%\KermariaVpnL3Active`. Ne pas supprimer les journaux anti-rejeu ou changer l'identité du poste pour relancer un ordre.

L'endpoint de distribution doit être accessible par le réseau de transport, sans le tunnel. Le service tourne sous LocalSystem en démarrage automatique et interroge périodiquement le serveur. Un état `Running` ne prouve pas une consultation : rechercher les événements `inventory_reported` et `no_update_available`, ou le handoff et les résultats réels.

## Publier B depuis l'administration

Le parcours qualifié emploie les API d'administration authentifiées, avec permission serveur, raison et clé d'idempotence. Il ne modifie pas directement les journaux de stockage.

1. Signer le paquet et le catalogue avec les composants RC2 existants ; le signataire et sa clé restent dans le magasin approuvé. Créer une révision supérieure du catalogue et une séquence de paquet neuve. Une version existante ne doit jamais être réassociée à d'autres octets.
2. Déposer le catalogue signé, téléverser le vrai MSI, demander son approbation Authenticode et sa publication. Les accusés de chaque appel doivent être conservés.
3. Renouveler la politique machine signée pour le seul poste autorisé si nécessaire. Le contrat RC2 actuel la borne à 15 minutes ; conserver cette limite et traiter un refus temporel sans rejouer un ordre expiré.
4. Créer le plan ciblé, puis laisser le service client récupérer l'ordre, télécharger et installer B. Ne pas lancer le MSI B manuellement pour prouver le cycle automatique.
5. Le service draine la session active avant MSI et conserve un verrou de maintenance. Vérifier la chaîne : journal `launching`, journal Windows Installer, code, ProductCode/ProductVersion réels, santé, résultat mTLS, accusé durable, puis inventaire serveur. Une seule étape positive ne vaut pas le résultat complet.
6. Dans la console, lire les versions déclarées et les résultats avec leur date. Ce sont les dernières observations reçues ; elles ne prouvent pas à elles seules que le poste soit encore disponible.

Les scripts de publication utilisés et leurs accusés sont conservés dans `evidence-reprise-20261108`. La configuration de signature et les jetons ne doivent pas être copiés dans le chat ou Git.

## Reconnexion, règles et reboot

La connexion après maintenance est manuelle dans le parcours qualifié. Le client B se reconnecte au profil existant après installation et reboot. Le GUID demandé à Wintun est désormais stable pour organisation/hub/profil. Les anciennes règles du laboratoire liées à un GUID aléatoire ont été migrées une fois, avec les mêmes adresses, le même pair, le même type ICMP et le même profil Public. Ne pas élargir les règles pour masquer une perte de trafic.

Après un reboot, vérifier les services Auto, la version MSI, l'empreinte du profil, le polling mTLS avant connexion VPN, puis l'admission QUIC et un contrôle de trafic ciblé. Les preuves finales de cette campagne comprennent ces lectures natives et un ping par sens ; elles ne remplacent pas les acquis ICMP 3/3 préservés.

## Échec, réparation et désinstallation

Un ordre expiré ne doit pas être installé. Le service conserve le handoff et le paquet en quarantaine après exclusion d'un lancement MSI, puis remonte l'échec authentifié et attend un nouvel ordre signé.

Si MSI rend 0 mais que la santé est absente, conserver le verrou et les journaux ; ne pas annoncer `installed`. Une réparation explicite doit conserver son véritable journal MSI, son code, l'identité du paquet et l'empreinte du profil. Le nouveau service vérifie le reçu protégé et l'état MSI/SCM/signatures avant de lever la maintenance et d'acquitter l'état réparé. La réparation 0.2.5 de cette campagne reste distincte de la qualification automatique A→B.

La désinstallation du client final 0.2.6 a été réalisée par son ProductCode, puis sa réinstallation depuis le MSI signé conservé : codes 0/0, services/produit absents entre les deux, profils et configuration updater conservés. Le retrait du serveur de relais a également été qualifié en conservant ses données. Ne pas utiliser ces opérations pour reprendre les suppressions V2-11 refusées.

Les codes 3010/1641 restent un redémarrage requis sans faux succès ; cette campagne n'a pas exercé leur réconciliation native. Le traitement d'une phase `launching` ambiguë demande une revue, pas une deuxième exécution aveugle de MSI.

## Avant tout premier déploiement réel

Consulter le rapport `V212_NATIVE_UPDATE_20261108.md` : filière de confiance/signature et PKI durable, publication CRL sur 18080 actuellement absente, renouvellement des politiques machine de 15 minutes, endpoint hors laboratoire, bootstrap neuf et installateur générique restent à établir. Les succès des VM préprovisionnées ne lèvent pas ces limites.