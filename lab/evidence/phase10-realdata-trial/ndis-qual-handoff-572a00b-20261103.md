# Remise de qualification NDIS DATA_TRIAL — sans pose

## Identité et portée

- Branche `lab/p10-realdata-trial-01`, HEAD initial de la remise `0a6a961` ; dernière source pilote `572a00b3eae97eb5f9bc478d480680e4a2f163bf`, dernier changement service `8f812c9`. Le commit documentaire final est relevé dans le manifeste hors Git.
- Cible réservée par une autre conversation : `KVP-P10-NDIS-QUAL-01`, **VMId Hyper-V annoncé** `40900de7-8bf6-434e-8575-e626c52ecd14`. Son UUID SMBIOS invité est une valeur **distincte à relever**, jamais déduite du VMId. OOBE, diagnostics et checkpoint restent à la charge de l'autre conversation.
- Paquet hôte hors Git : `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-ndis-qual-handoff-572a00b-8f812c9-01\`. `manifest.json` liste chaque fichier et son SHA-256. Aucun certificat, clé, politique, mot de passe ou jeton n'est inclus. **Le CAT et le SYS sont non signés ; le paquet n'est pas installable dans l'état.** Aucun transfert vers la VM, signature, installation, chargement ou modification Hyper-V n'a été effectué ici.

| Fichier dans la remise | Octets | SHA-256 | Rôle |
| --- | ---: | --- | --- |
| `driver/KermariaVpnLabDataTrial.inf` | 1 414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` | PnP `ROOT\KERMARIAVPNLAB` |
| `driver/KermariaVpnLabDataTrial.sys` | 73 216 | `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` | Release exact `572a00b` |
| `driver/kermariavpnlabdatatrial.cat` | 1 243 | `EB247832606F28463D2C4F7A8FF538BA1F72DD50841F95CDFFFB8457BBE51A5B` | CAT **non signé**, empreinte avant toute future signature |
| `symbols/KermariaVpnLabDataTrial.pdb` | 905 216 | `DD59C3E73AB93D3FAA7216832016CE716B4DF77456463CE2545A1806E4910C61` | Symboles Release |
| `service/Kermaria.Agent.exe` | 73 705 199 | `56EB75EAAB9F87EEC5807150C5D00C6279480FE5D1AE808412900095151B4F3C` | Publication Windows x64 autonome du service courant |
| `service/Kermaria.Agent.pdb` | 42 268 | `372B7ACA8C65FD8055EFB486C0CA209ACCA5E96E6FF45F9B895F35E794FE6C2D` | Symboles du service |
| `service/msquic.dll` | 537 400 | `7B32A336B638570BFF7B2F4782EBDC05B8C70FAC76FDB412F3E8A3C181C32A61` | DLL Microsoft, signature Authenticode `Valid`, à côté de l'EXE |
| `server/kvp-server-lab.exe` | 8 864 749 | `62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9` | Serveur de la [recette QUIC inter-VM](intervm-quic-20261102-a1/README.md) |
| `server/kvp-crl-host-lab.exe` | 4 293 605 | `112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312` | Hôte CRL de cette recette |
| `tools/service-lab.ps1` | 4 444 | `CF8834A2F6A264A26FBEF74E864323095FCC17AD56E75AB609EC80687D69700C` | Gestion SCM avec garde UUID SMBIOS |

Le build pilote [EWDK/gate](wdk-p10-final-ndis-572a00b-01/README.md) et le [prévol INF/CAT](package-p10-final-package-572a00b-01/README.md) ont rendu 0. Cette compilation ne démontre aucun chargement ni comportement NDIS. Les deux exécutables serveur sont ceux dont les SHA-256 ont été observés pendant la recette QUIC synthétique ; cette recette ne contient pas de miniport. L'EXE du service est aussi `NotSigned` selon Authenticode ; vérifier la politique d'exécution de la VM avant toute future pose, sans la modifier pour le forcer. La publication du service a réussi, mais **son EXE publié n'a pas exécuté QUIC dans cette remise** ; `msquic.dll` correspond à la DLL Microsoft déjà validée lors de la recette synthétique.

## Contrat binaire vérifié par rapport à la source figée

Le SYS du paquet correspond par SHA-256 au build de la source `572a00b`. Le code C de cette source et l'encodeur C# de `8f812c9` utilisent les mêmes `CTL_CODE(FILE_DEVICE_UNKNOWN, fonction, METHOD_BUFFERED, accès)`, tailles et champs :

`python windows/client/Kermaria.Client.Tests/test-kvl1-cross-contract.py` a rendu **0** après repointage du parser C sur `572a00b` et ajout du typedef `VOID` à sa seule doublure de compilation : vecteur KVL1 .NET accepté par le parser C, flags et réserves invalides refusés. Le premier essai avait échoué à compiler la doublure faute de `VOID` ; aucune source pilote n'a changé. Ce test prouve le codec de cette révision, pas un IOCTL Windows.

| Opération | Requête → réponse | Champs contraignants | Lecture de la compatibilité |
| --- | --- | --- | --- |
| KVC1/KVI2 | 8 → 16 ; 16 → 48 | bit de capacité KVL0 ; LUID, génération, InstanceId, MAC | Le service refuse l'absence du bit ; KVI2 fournit l'identité PnP avant claim. |
| KVB2/KBR0 | 24 → 48 | LUID, génération ; réponse InstanceId et MAC | Le même FILE_OBJECT obtient le claim exclusif après la barrière de drainage noyau. Ancien pilote ou identité différente : refus. |
| KVA1/KVR0, KVR1/KVR0 | 88 → 16 ; 40 → 16 | LUID, génération, InstanceId, MAC, tag organisation, nonce, échéance | KVA1 naît après admission KVP3 ; KVR1 garde le même nonce/propriétaire et doit étendre l'échéance. |
| KVE1/KVE0 | 24 → 32 | nonce ; epoch, génération, échéance | Instantané préparatoire, sans ouverture des données. |
| KPR1/KPH1 | 56 → 0 chacun | direction 1/2, LUID, génération, epoch, nonce | Les deux directions doivent appartenir au même claim/bail/FILE_OBJECT ; KPH1 frais est requis. |
| KVL1/KVL0 | 72 → 80 | LUID, génération, epoch, nonce, session KVP3 16 octets, flags 7 ; réponse avec échéance et numéro d'admission | ACK positif seulement après commit noyau. La session KVP3 provient de QUIC authentifié ; le noyau fait confiance au SID du service pour cette assertion. |
| TX_PULL/RX_PUSH KVK1 | 56 → 0..1514 ; 56+60..1514 → 0 | InstanceId, tag organisation, génération, opération 1/2 | Les IOCTL utilisent le **même handle** que le claim. Le service limite les trames access à 60..1514 octets sans VLAN ; le noyau revalide l'admission et le propriétaire. |

Le contrôle est `\\.\KermariaVpnLabControl`, DACL `SYSTEM` ; chaque IRP exige aussi le SID `KermariaVpnLabAgent` `S-1-5-80-2852719337-3089459185-2470710628-3527147677-3026622714`. `sc.exe showsid KermariaVpnLabAgent` a retourné exactement ce SID sur RDC-07, en lecture seule. Une future pose SCM doit être LocalSystem avec `sidtype unrestricted` (le script `service-lab.ps1` le configure). Un administrateur local interactif ne remplace pas cette identité. `QuicTransportLab` exige l'ALPN `kermaria-lab/3` et un couple IP LAB_ONLY en `198.18.0.0/15` ou loopback ; l'ACK est impossible sans nouvelle campagne mTLS/Ed25519 valide et profil MAC/port/VLAN conforme. La politique de novembre 2 est expirée et exclue du paquet. Les anciens commentaires du codec C# sur KVC1 décrivent un état historique : le chemin SCM actif utilise `DriverControlLab.VerifyCapabilities` et `SubmitReadiness`, qui acceptent le bit et KVL0 versionné.

## Recette progressive proposée — aucune commande ci-dessous exécutée dans la VM

**Précondition générale.** La conversation infrastructure remet l'inventaire de la VM, l'UUID SMBIOS invité et un checkpoint actuel vérifié. Une **autorisation distincte** nomme le paquet et les opérations de signature, pose et charge. Il faut d'abord produire un **nouveau CAT signé et accepté** par la politique d'intégrité réelle, avec nouvelle empreinte et nouveau manifeste ; ne jamais appliquer les commandes PnP au CAT non signé de cette remise. Si aucune voie de signature acceptée n'existe, arrêt avant pose. Préparer des certificats/politiques éphémères non expirés par une voie de transfert autorisée ; ne pas réutiliser la campagne QUIC du 2 novembre.

1. **Intégrité avant pose, lecture seule.** Dans le dossier réellement déposé et relevé dans l'invité, comparer chaque fichier de `manifest.json` :

   ```powershell
   $bundle = '<chemin du dossier remis et vérifié dans la VM>'
   $manifest = Get-Content -LiteralPath (Join-Path $bundle 'manifest.json') -Raw | ConvertFrom-Json
   foreach ($entry in $manifest.Files) {
       $path = Join-Path $bundle $entry.RelativePath
       $item = Get-Item -LiteralPath $path -ErrorAction Stop
       $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
       if ($item.Length -ne $entry.Bytes -or $hash -ne $entry.SHA256) { throw "Échec d'intégrité : $($entry.RelativePath)" }
   }
   Get-AuthenticodeSignature -LiteralPath (Join-Path $bundle 'driver\kermariavpnlabdatatrial.cat')
   ```

   Le résultat `NotSigned` actuel est un **arrêt attendu**, pas une invitation à changer les protections. Refaire le contrôle sur le paquet signé séparé si autorisé.

2. **PnP et état initial, après autorisation.** Relever avant toute mutation `Get-PnpDevice -Class Net`, `pnputil /enum-drivers`, `Get-NetAdapter`, `verifier /querysettings`, CodeIntegrity et `C:\Windows\INF\setupapi.dev.log`. Si aucun périphérique racine exact n'existe, l'outil WDK `devgen /add /bus ROOT /hardwareid "ROOT\KERMARIAVPNLAB"` peut le créer ; il n'est pas redistribué dans ce paquet. Installer **uniquement le paquet signé approuvé** avec `pnputil /add-driver "<INF signé approuvé>" /install`. Relever code de sortie, `InstanceId`, `PublishedName`, chemin/SHA-256 du SYS chargé, état PnP, InterfaceGuid et MAC. Vérifier `Get-NetAdapter` : `Disconnected` avant bail/ACK. Un `Connected` spontané est un **arrêt**. [DevGen](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/devgen-command-syntax), [PnPUtil](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax).

3. **Contrôle noyau sans admission.** Après pose SCM autorisée, relever dans l'invité `sc.exe qc KermariaVpnLabAgent`, `sc.exe qsidtype KermariaVpnLabAgent`, `sc.exe qfailure KermariaVpnLabAgent` et l'UUID SMBIOS par `(Get-CimInstance Win32_ComputerSystemProduct).UUID`. Le script livré `tools/service-lab.ps1 -Action Install -Scope LAB_ONLY -ExpectedGuestSmbiosUuid '<UUID SMBIOS invité>' -PublishDirectory '<service du paquet>'` est une commande future ; le VMId Hyper-V annoncé **n'est pas** son paramètre. Avec `KVPN_LAB_CONTROL_SELFTEST=LAB_ONLY`, `KVPN_LAB_CONTROL_LUID` et `KVPN_LAB_CONTROL_EXPECT_MAC` correctement provisionnés dans le contexte SCM, le journal Application doit contenir `kernel_ipc_probe PASS`, un seul claim et `data=Denied`. Ce test emploie KVB1 : il prouve le contrôle, **pas** KVB2 ni l'ACK.

4. **Admission réelle, une VM et serveur isolé.** Démarrer le serveur et la CRL avec deux écoutes liées à leurs IP privées, après nouvelle campagne mTLS/Ed25519 et ACL par défaut deny. Configurer le service avec `KVPN_LAB_SESSION_ENABLED=LAB_ONLY`, `KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY`, IP locale/serveur, port QUIC, nom TLS, LUID/InstanceId/MAC relevés, organisation/hub/port/VLAN signés et SHA-256 des certificats dans `LocalMachine`. Ne mettre aucun secret dans l'environnement. Le chemin réel doit franchir KVB2/KBR0, KVA1/KVR0, KVE1, deux KPR1 puis KPH1, KVL1/KVL0, avant `Connected`. Le journal `readiness stage=candidate`, `pumps_reserved`, puis `acknowledged` prouve seulement les étapes observées par le service ; corréler avec traces noyau/NDIS et compteurs pour confirmer la transition. Sans KVL0 valide ou si QUIC tombe, les portes restent fermées et le lien doit devenir `Disconnected`.

5. **Première trame et sémantique des preuves.** Capturer côté miniport la trame ARP réellement émise par la pile Windows et l'événement NDIS TX ; confronter son SHA-256 au `tx_pull_local`, puis au `quic_write_local`, au relais serveur, au `quic_read_local` du pair et à `rx_push_local`. `quic_write_local` signifie écriture de flux achevée, **pas** remise au pair. `rx_push_local` signifie que l'IOCTL a accepté une copie ; le worker peut ensuite la jeter après Pause/révocation. Pour déclarer l'indication RX, exiger la trace NDIS/compteur RX **après** `KvpRxIndicateCopy` et une capture de réception à l'interface Windows du pair ; une réponse ARP de la pile puis ICMP VPN prouve le parcours de bout en bout. Une seule VM sans pair admis ne peut pas démontrer l'échange A↔B. Archiver les compteurs TX handoff et RX success/discard séparément des livraisons distantes.

6. **Pause/Restart/Halt, après les gates précédents.** Activer Driver Verifier uniquement sur `KermariaVpnLabDataTrial.sys` dans la VM jetable et relever `verifier /querysettings`. Capturer les traces avant `pnputil /restart-device "<InstanceId relevé>"`, puis, sur essai distinct, `/remove-device` pour le retrait PnP. Vérifier `Disconnected`, une seule complétion TX/NBL, aucune indication RX après drainage, aucune admission d'ancienne génération et arrêt propre des pompes/SCM. Un retrait ROOT PnP n'établit pas à lui seul un retrait surprise matériel. Sur bugcheck, deadlock, double complétion, ACK malgré perte de présence, ou ressource non drainée : arrêter et conserver dumps/traces. [Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier), [PnPUtil](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax).

## Collecte et retour arrière

Pour chaque gate : heure UTC, VMId/UUID SMBIOS, commit, empreintes du paquet **signé réellement installé** et du SYS chargé, codes de sortie PnP/SCM, InstanceId/PublishedName/InterfaceGuid, `Get-NetAdapter`/statistiques, `setupapi.dev.log`, CodeIntegrity/Operational, System, Application `lab_session`, journaux serveur/CRL, ETW/trace NDIS, captures Ethernet et compteurs OID, identifiants session/génération/epoch/admission. Une erreur d'identité, de hash, de signature, de SID ou un `Connected` prématuré est un arrêt avant le gate suivant.

Après sauvegarde hors invité : arrêter service/transport, `verifier /reset` et redémarrer si Verifier était activé ; utiliser `tools/service-lab.ps1 -Action Uninstall` avec l'UUID SMBIOS exact ; retirer seulement l'`InstanceId` et le `PublishedName` relevés avec `pnputil /remove-device` puis `pnputil /delete-driver <oem#.inf> /uninstall` si ces opérations ont été autorisées. Si le nettoyage ne peut être prouvé, demander à la conversation infrastructure de restaurer **son checkpoint identifié** après extraction des preuves. Confirmer absence du nouveau miniport/service, retour de Verifier à l'état initial et état de l'interface privée. Aucun de ces retours arrière n'a été exécuté dans cette préparation.
