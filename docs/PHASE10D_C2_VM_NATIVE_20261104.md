# Phase 10D — C2 indépendante et retour arrière natif du 4 novembre 2026

**GO limité : création et restauration native de C2 dans sa configuration réseau de transport actuelle. NO-GO : pilote DATA_TRIAL sur C2, échange Ethernet et qualification après installation.** Base Git 10fd4d89313f7df3f222deb941013385eedb4218. Aucun pilote Kermaria n'a été signé, installé ou chargé pendant ce chantier.

## VM et isolement

C2 KVP-P10D-C2-DISPOSABLE-20261104, VMId 69cc8775-23ae-4651-90e7-1804cf8ad68b, a été créée depuis le média C:\ISO\fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso, SHA-256 2F11A0D7698209DB2D3D78C66DF53FE571433B5E7604E02578F103E772A378D3. L'index 5 est Windows 11 Professionnel 25H2, build 26200.8875. Son VHDX autonome F:\KVP-P10D-C2-DISPOSABLE-20261104\C2-final-system.vhdx a pour SHA-256 avant premier démarrage 4440FF76808F5FFE055A5D4ECC1D60E676BCCF629F7B82EC6FF8A828FBA97D76. Il n'est pas issu des disques de QUAL, B ou R. F: était NTFS Healthy avec 4 606 852 669 440 octets libres au prévol.

C2 est Gen 2, Secure Boot On dès sa création et après restauration, vTPM actif et prêt, 6 Gio de mémoire, un disque système. Windows renvoie LicenseStatus=5 : activation et licence opérationnelle restent à établir. L'événement système TPM-WMI 1040 est observé après restauration ; sa cause n'est pas déterminée et l'attestation TPM n'est pas qualifiée. L'activation d'une signature par attestation et la compatibilité du CAT historique avec Windows 11 25H2 restent hors de cette preuve.

Après prévol, une seule carte KVP-C2-Transport, MAC Hyper-V 00-15-5D-00-D4-4E, a été attachée à vSwitch-KVP-P10-B, Private, ID f0e42b40-096d-4807-aa63-e3dc077f5a96. Dans l'invité, elle porte 198.18.20.3/24, sans passerelle IPv4 ni serveur DNS. **Cette MAC est celle de la carte de transport Hyper-V ; elle n'est pas une MAC PnP DATA_TRIAL.**

Le prévol a trouvé exactement B et le relais sur ce switch, respectivement .2 et .1, sans adresse .3 ; l'interrogation ICMP de .3 depuis le relais échouait avec voisin inaccessible. Le relais présentait le forwarding IPv4 désactivé, aucun NAT ni bridge détecté. Les tables IPv4 de C2 et QUAL ne comportent ni route vers le sous-réseau opposé ni route par défaut ; les pings C2 → QUAL 198.18.10.3 et QUAL → C2 .3 ont échoué. Les adresses IPv6 observées sont locales au lien et le forwarding IPv6 est désactivé sur C2, QUAL et le relais. Ces observations bornées n'établissent pas une propriété d'isolation contre toute modification ultérieure. B et le relais n'ont pas été reconfigurés.

## Restauration réellement exécutée sur C2

Après installation initiale de Windows et configuration réseau, témoin 1 SHA-256 63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D, témoin 2 absent, un checkpoint standard a été créé VM arrêtée, ID c64ff38c-d29f-41be-8496-582400930922, à 09:29:08 UTC. Après redémarrage, témoin 1 modifié en CD1C180AADE9DA45ABDD55F04683312F772ABB50EA03709854279943F83B9662 ; témoin 2 ajouté, hash B004D31E4631659566B0B32FE23E4E3FCB8E23314FAEC3EF51D74C0C7B2F87FC.

La VM et le checkpoint ont été identifiés ensemble par leurs ID ; Restore-VMSnapshot a été exécuté sur l'objet correspondant, puis C2 redémarrée. Le contrôle a rendu ROLLBACK_C2_PASS, code 0 : hash initial retrouvé, second témoin absent, Windows 25H2 build 26200.8875, Secure Boot On, TPM prêt, EventLog, RpcSs et Winmgmt Running et Automatic. Le nom et l'ID du switch, le nom et la MAC de la carte, son index et 198.18.20.3/24, l'absence de DNS et de route par défaut ont été comparés avant/après. Un contrôle indépendant ultérieur confirme C2 Running et le checkpoint conservé.

Ce test démontre la restauration du disque et de la configuration réseau tels qu'ils étaient **avant installation du pilote**. Il ne démontre ni retour arrière après pose ou remplacement du pilote, ni qualification de QUAL, B, R, ni fiabilité de l'installation d'un paquet signé. La signature et la conformité du CAT sont des préalables séparés.

## Journal et reprise

Les [preuves natives](../lab/evidence/phase10-realdata-trial/c2-vm-native-20261104/) contiennent le prévol des VM et switches, le prévol réseau et QUAL, les états IPv6, l'attache, la création, la base, le checkpoint, les modifications de témoins, la restauration, l'état après et la lecture indépendante ; les scripts create-c2.ps1, attach-c2.ps1, verify-c2.ps1 et restore-c2.ps1 documentent les opérations. Le credential local C2 est chiffré DPAPI hors Git dans %LOCALAPPDATA%\KermariaVPN\KVPC2Disposable.cred.xml, accessible au compte propriétaire ; aucun secret n'est archivé dans les preuves.

La première préparation, initialement orientée vers une autre configuration Secure Boot, a été interrompue sur instruction avant la création de toute VM. Son VHDX incomplet C2-system.vhdx a été détaché puis conservé ; le VHDX final est une nouvelle application intégrale de l'ISO. Le premier essai de collecte réseau a signalé une erreur sur le ping négatif et a néanmoins écrit le témoin initial ; le second s'est arrêté sur ce témoin existant. Son hash et l'absence du second témoin ont été relus, puis le script a accepté uniquement cet état attendu avant de créer le checkpoint. Aucun résultat de ces essais partiels n'est présenté comme une restauration réussie.
