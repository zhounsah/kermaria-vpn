# RC2 — candidate 0.1.6 et liaison privée DEV, 7 novembre 2026

## Artefacts locaux, sans publication

La source client `3d81512abf37902b5a6687266c818e039cc26931` a produit le MSI WiX 5 LAB_ONLY `0.1.6`, supérieur à la version 0.1.5 installée sur le clone. Le MSI signé se trouve hors Git sous `BuildRuns/rc2-integration-20261107/delivery-016-signed-20261107` ; SHA-256 `6294FBB3393F218E48516211347331365FDACA44D65899CE5C003D60F4BCE227`, taille 182 304 768 octets. Son manifeste porte le même SHA-256 et le signataire LAB_ONLY attendu. La signature sur l'hôte de construction indique `UnknownError` faute de chaîne LAB approuvée à cet endroit ; elle n'a **pas** été contrôlée dans l'invité pour cet artefact. Il n'a été ni transféré, ni publié, ni installé.

L'API serveur `win-x64` autonome et le Web ont été compilés localement depuis la branche d'intégration. Après découverte du besoin d'une interface dédiée, la source du listener permet désormais `198.18.30.1` en plus des deux adresses LAB existantes. Le test de configuration accepte uniquement cette nouvelle adresse côté serveur et refuse l'adresse cliente `198.18.30.2` ; la suite d'intégration serveur passe. Le client MSI 0.1.6 a été construit avant cette modification **serveur uniquement** : ses octets et sa source client n'ont pas changé. La compilation Web avait réussi avant cette modification, qui ne touche pas `server/web`. Les essais utilisent des fixtures et ne prouvent ni listener mTLS natif ni remise d'ordre.

Après ce changement serveur, `dotnet publish` de l'API et de `Kermaria.UpdateSigner` en Release autonome `win-x64` a réussi sans avertissement bloquant. Les répertoires locaux hors Git sont `server-api-016-private-local` (EXE SHA-256 `299AE1322D16AE7043ADE86C09B7248298CFA1B6FB4FE1D39403A7446776F20B`) et `server-signer-016-local` (EXE SHA-256 `4C8A6874AFEA8F3948BCB2080FB507A6EC86A15C9B619222E6E5A9DF1D0BB552`). Le Web `dist` a été construit avec `npm run build` ; son `index.html` a SHA-256 `A77FD90281368082F8A7A9F01CF661DA03B075230591C132747750CC550A080C`. Ces empreintes décrivent des fichiers locaux, pas un paquet transféré ou validé dans la VM.

## Réseau isolé observé

Sur `KERMARIA-SRV-01.home.bzh`, un commutateur Hyper-V **Private** `vSwitch-KVP-RC2-UPDATE-PRIVATE`, ID `18123258-6829-46be-9190-b48b8639283c`, relie exactement deux nouvelles cartes `KVP-RC2-UPDATE` :

| VM DEV | ID Hyper-V | MAC nouvelle carte | IP invitée |
| --- | --- | --- | --- |
| `KVP-P10-SERVER` | `c31f4734-7a60-4851-8925-a4c70175a0e1` | `00-15-5D-00-D4-60` | `198.18.30.1/30` |
| `KVP-RC2-MSI-QUAL-CLONE-20261107` | `a7dc1752-04e2-4854-9e35-e293e7ba4345` | `00-15-5D-00-D4-61` | `198.18.30.2/30` |

Les deux cartes étaient `Up`, les adresses `Preferred`, sans route IPv4 par défaut, avec forwarding désactivé. Chaque invité a résolu le MAC de l'autre. Deux règles entrantes ICMPv4 temporaires, limitées aux IP et interfaces de cette liaison, ont permis à `Test-Connection -Count 2 -Quiet` de rendre `true` de chaque côté ; les règles ont ensuite été retirées et leur absence confirmée. Le profil Windows de ces cartes reste `Public`. Aucun listener TLS ni règle pare-feu pour sa distribution n'a été ouvert. Cette preuve porte sur le réseau privé Hyper-V, pas sur une mise à jour automatique ni sur le tunnel VPN.

Un contrôle final en lecture seule a confirmé le commutateur toujours `Private` avec exactement deux cartes, les deux IP présentes et zéro route par défaut. Les deux règles ICMP temporaires étaient absentes. Sur le serveur, `KermariaVpnControlApiLab` était `Running` avec une écoute `127.0.0.1:5088` ; sur le clone, `KermariaVpnUpdate` était `Running` et `KermariaVpnLabAgent` `Stopped`. Aucun de ces états ne prouve que le client reçoit un ordre.

Retour arrière ciblé si la liaison doit être retirée : dans chaque invité, retirer uniquement son IP `198.18.30.x/30` après vérification de la MAC et de l'index ; sur l'hôte, retirer seulement les deux cartes `KVP-RC2-UPDATE` des deux VM identifiées par leurs UUID ; retirer le commutateur par son ID seulement après vérification qu'il est `Private` et n'a plus aucun adaptateur. Ne pas toucher aux cartes et commutateurs préexistants. Aucun retour arrière n'a été déclenché.

## Portes encore fermées

La VM serveur exécute encore la release `508d822` sur `127.0.0.1:5088`, sans listener machine ; sa release Web ne contient pas la dernière politique automatique. La commande de préparation de l'archive Web et la commande combinée signature des métadonnées/dépôt/approbation avaient reçu `blocked by policy` avant exécution. Elles ne sont pas rejouées ni remplacées par une autre méthode de transfert. Une ancienne tentative d'initialisation de CA LAB_ONLY a aussi été refusée. Aucun motif détaillé de ces refus n'est connu.

La reprise officielle requiert **une autorisation d'exécution explicite du contrôle qui a refusé ces opérations**, pour les actions et cibles exactes : (1) préparer et déployer la release API/Web de cette branche uniquement sur `KVP-P10-SERVER`, avec conservation de l'ancien binaire et vérification SCM/écoute ; (2) émettre une CA/CRL LAB_ONLY et des certificats serveur/client actuels, avec SAN IP serveur `198.18.30.1`, chaîne, révocation et enrôlement client signés ; (3) signer les métadonnées de la version 0.1.6 avec la clé machine dédiée, déposer son MSI vérifié, l'approuver et le publier par les API administratives auditées. Cette autorisation doit nommer la procédure et le périmètre DEV ; `approval_policy=never` ne peut pas la remplacer. Le pin Authenticode, la politique machine et le certificat client doivent être vérifiés dans les invités avant l'ouverture du listener.

Après levée de ces portes : ordre automatique depuis la console, polling mTLS, téléchargement, validation des signatures et d'Authenticode, exécution MSI, version installée, résultat idempotent et reprise des services doivent être observés avec les mêmes identifiants de déploiement. Ensuite seulement, injecter un échec contrôlé et démontrer une récupération automatique du produit et des services. Le code courant restaure le mode de l'agent dans les états SCM observables ; il ne fournit pas encore un rollback automatique du produit MSI. **Aucun GO RC2** n'est acquis.
