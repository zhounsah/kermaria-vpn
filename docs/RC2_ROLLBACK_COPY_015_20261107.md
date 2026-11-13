# Retour au checkpoint après réinstallation MSI 0.1.5 — 7 novembre 2026

## Portée et porte

La seule cible du retour est la copie jetable `KVP-RC2-MSI-UNINSTALL-015-20261107`, ID Hyper-V `26e55831-657f-4b76-8d5f-998a3f5cf93b`, sur `KERMARIA-SRV-01.home.bzh`. Cette copie avait [désinstallé](RC2_UNINSTALL_015_20261107.md) puis [réinstallé](RC2_REINSTALL_015_20261107.md) le MSI 0.1.5 avec code Windows Installer `0`. Elle était arrêtée, avec zéro carte attachée à un commutateur et ses disques sous `F:\KermariaVPN\Recovery\Restores-20261107\KVP-RC2-MSI-UNINSTALL-015-20261107`.

Le checkpoint de l'état **post-désinstallation, avant réinstallation** était unique : `POST-RC2-UNINSTALL-015-20261107`, ID `e7e43f7c-9adb-4380-8bdf-3bea20d5fb92`. Un export séparé de l'état pré-désinstallation 0.1.5 était conservé sous `F:\KermariaVPN\Recovery\20261107\KVP-RC2-MSI-UNINSTALL-015-20261107` avec une configuration et un VHDX. Le clone principal `KVP-RC2-MSI-QUAL-CLONE-20261107`, ID `a7dc1752-04e2-4854-9e35-e293e7ba4345`, était en marche et hors cible. Ces identités, chemins, états et l'absence de liaison réseau ont été vérifiés immédiatement avant le retour.

## Retour et observations invitées

`Restore-VMSnapshot` a été appliqué à l'ID du checkpoint et à cette copie seulement. Hyper-V a rendu la copie `Off`, avec le même ID de VM et zéro carte connectée. Après contrôle du disque sous le répertoire de la copie, la VM a démarré à froid ; l'invité a rapporté un boot du 7 novembre à 08:01:28 +01:00.

Windows Installer ne rapportait plus aucun produit apparenté à l'`UpgradeCode` Kermaria. Les services `KermariaVpnLabAgent` et `KermariaVpnUpdate` étaient absents, de même que les cinq exécutables du manifeste. Le fichier de résultat de désinstallation, présent avant le checkpoint, était présent ; le journal et le résultat de réinstallation, créés après le checkpoint, étaient absents. Les 782 fichiers inventoriés sous `C:\ProgramData\KermariaVpnLab` et `C:\ProgramData\KermariaVPN\Update` avaient toujours le condensat des chemins normalisés et SHA-256 `32C1316AA38F2D86C317E9FC4F27DE926AE4EF473D3704FB5FF3CE17B12BC9D9`. Aucun fichier inventorié ne portait l'attribut point de réanalyse. Le miniport PnP restait `0.0.1.4` et l'adaptateur `Disconnected` ; `EventLog`, `RpcSs` et `Winmgmt` étaient `Running`.

La copie a ensuite été arrêtée, toujours sans commutateur ; le clone principal est resté en marche. Ce contrôle établit que **ce checkpoint Hyper-V précis** restaure les composants MSI et les témoins observés à leur état post-désinstallation sur cette copie. Il ne prouve pas un retour automatique déclenché par le client après échec MSI, la restauration fonctionnelle d'une identité VPN réelle ni l'égalité de tout l'état Windows avec une baseline complète. Aucun pilote n'a été installé, retiré ou modifié.
