# Quatre blocages de la validation native — 5 novembre 2026

**Résultat : NO-GO pour le parcours VPN natif.** Le compte local de la nouvelle VM a été renouvelé et son nouveau checkpoint restauré avec succès. Aucun certificat ni politique n'a été émis, aucun miniport installé, aucun profil pilote activé et aucune session QUIC créée. Les [preuves](../lab/evidence/native-unblock-20261105/README.md) sont horodatées. C2, la production et la phase 10E n'ont pas été touchées.

## Périmètre

Départ : branche `lab/p10-realdata-trial-01`, dépôt propre, commit `b71e284`. Seule VM modifiée : `KVP-P10-WPF-NATIVE-20261105` (`f3449f28-bf6d-44e1-9041-d376dcfae087`), invitée `KVP-P10-WPF-05`, sur `KERMARIA-SRV-01.home.bzh`. L'identité, l'unique NIC, le switch **Private** `vSwitch-KVP-P10-B` (`f0e42b40-096d-4807-aa63-e3dc077f5a96`), Secure Boot, vTPM et l'absence de route par défaut ont été contrôlés. Aucune interface physique ou configuration globale d'hyperviseur n'a changé.

## 1. Secret et retour arrière

L'inventaire des emplacements standard, sans lecture du contenu, trouve `C:\Windows\Panther\unattend.xml`. Le fichier reste en place ; sa suppression avait été refusée par le contrôle automatique et n'a pas été retentée. Le mot de passe de `KvpNativeAdmin` a été remplacé par une valeur aléatoire, gardée dans un fichier DPAPI hors Git. Une authentification PowerShell Direct avec le nouveau compte a réussi, celle avec l'ancien a été refusée.

Le checkpoint initial `0dbee468-ef77-4e2b-9210-efe0ba65513b` précédait la rotation et pouvait réintroduire l'ancien compte. VM arrêtée, un checkpoint Standard `KVP-WPF-NATIVE-ROTATED-20261105` (`68d7ed83-87e3-4aa1-b8e5-bc314889f922`) a été créé. Sa restauration réelle a fait disparaître un fichier témoin ajouté après le checkpoint ; le nouveau compte a de nouveau été accepté et l'ancien refusé. Le premier contrôle a expiré durant le démarrage invité ; le contrôle ultérieur établit le résultat. L'ancien checkpoint a ensuite été supprimé par ID exact ; le nouveau est le seul restant. Le service manuel a été remis à `Running` après restauration.

La suppression ciblée de l'ancien **fichier d'identifiant DPAPI sur l'hôte** a été refusée par le contrôle automatique (`blocked by policy`). Elle n'a pas été réessayée. Ce fichier et `unattend.xml` attendent une remédiation par une voie autorisée. L'ancien mot de passe est refusé dans l'état courant et après restauration du checkpoint restant. D'éventuelles sauvegardes externes n'ont pas été inventoriées ; elles ne sont pas déclarées sûres. L'isolation sur switch privé reste maintenue.

## 2. PKI et politique LAB_ONLY

La VM ne possède ni manifeste `%ProgramData%\KermariaVpnLab\profiles.json`, ni certificat Kermaria dans `LocalMachine\My`, `Root` ou `CA`. Les anciens certificats et politiques du laboratoire précédent sont expirés. Le code prévoit une clé machine CNG non exportable et une CSR (`MachineEnrollmentLab.cs`), un import de manifeste v2 à ACL contrôlée (`MachineManifestLab.cs`), des certificats publics liés aux empreintes et au profil (`PilotProfilesLab.cs`), et une politique Ed25519 côté relais (`crates/kvp-policy`). Cela ne produit pas une CA autorisée.

La procédure CA antérieure a été refusée avant exécution ; elle n'a été ni relancée, ni reformulée, ni transférée. **Premier prérequis externe pour l'admission :** une voie acceptée par le contrôle d'exécution pour créer une CA LAB_ONLY neuve, des certificats client/serveur, une CRL et la politique signée correspondante. Seuls les certificats publics et empreintes vont dans le manifeste ; les clés privées restent protégées hors Git. Aucun faux profil n'a été créé.

## 3. Miniport NDIS

Le paquet DATA_TRIAL est déposé mais pas installé. Les SHA-256 du CAT, de l'INF et du SYS sont dans `driver-readonly.json`. Le catalogue est auto-signé par `CN=Kermaria VPN NDIS LAB ONLY 20261101` ; `Get-AuthenticodeSignature` indique une chaîne terminée sur une racine non approuvée. Secure Boot est actif, aucun miniport PnP n'existe. Le SYS n'a pas de signature embarquée, ce qui ne disqualifie pas à lui seul une signature de paquet par catalogue. Aucun résultat `SignTool /kp`, signature acceptée par Windows, chargement noyau ou interface NDIS n'est prouvé.

La source INF est `windows/driver/package/KermariaVpnLabDataTrial.inx`. **La signature seule ne rendrait pas le VPN fonctionnel :** dans le code HEAD, `KvpLinkOwnerTrialAdmit` (`windows/driver/ndis_link_owner_trial_lab.c`) retourne toujours `0`, car l'attestation liant SID du service, session QUIC, bail, epoch et pompes TX/RX n'est pas encore vérifiée côté noyau. Ce verrou fail-closed doit être remplacé par une validation réelle et qualifié sous NDIS avant toute admission. Le SYS déposé n'a pas été assimilé à un build de cette source HEAD.

La suite requiert un build figé du code DATA_TRIAL, validation INF/CAT/SYS et membres du catalogue avec WDK/SignTool, qualification des gates d'admission, puis signature compatible avec l'OS et Secure Boot. L'outillage WDK n'est pas présent sur ce poste. Selon Microsoft, l'attestation peut concerner Windows 11 Desktop ; Windows Server 2016+ exige la voie HLK. La [checklist Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist) déconseille de signer pour diffusion un pilote de développement non qualifié. Après satisfaction de ces gates, installer sur **cette** VM et relever PnP, NDIS, SCM et rollback. Aucune protection Windows n'a été abaissée ; Pause/Restart/Halt et réinstallation destructive 10E restent suspendus. Voir les [options de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) et [testsigning/Secure Boot](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option).

Le banc `python3 windows/driver/tests/trial_admission_invariants_test.py` a rendu `0` sous WSL avec huit scénarios `PASS LAB_ONLY`, dont refus d'un TX sans disponibilité, rollback d'horloge et fermeture de propriétaire. Son lancement Windows direct a échoué faute de `cc` ; le passage sous WSL est un **test C à doubles**, pas un test NDIS Windows ni une preuve d'admission.

## 4. SCM, IPC, WPF et Web Admin

Après restauration et relance explicite, `KermariaVpnLabAgent` est `Running`, démarrage manuel, binaire `8e3fa15` avec `--service-lab`. Le pipe `KermariaVpnLabServiceReadOnlyV1` existe ; `KermariaVpnLabPilotV1` est absent. Sans manifeste v2, certificats ni miniport, `--service-lab-pilot` ne peut pas être lancé avec un profil authentique. Les commandes `list/status/connect/disconnect` en mode pilote n'ont pas été exercées. Aucun état `Connected` n'a été simulé ; `accepted` n'en serait pas une preuve.

La [capture WPF réelle de la reprise précédente](../lab/evidence/native-wpf-web-20261105/wpf-service-unavailable-real.jpg) montre `Service indisponible` et Connecter inactif. Aucune nouvelle capture de connexion n'existe. Aucun événement d'admission QUIC/mTLS, session noyau, session Web Admin ou révocation de ce cycle n'est revendiqué.

## Prochain essai décisif

Après émission/signature LAB_ONLY autorisée, implémentation et qualification de l'attestation noyau, et pilote accepté sous Secure Boot, importer un manifeste v2 correspondant à la clé machine et au miniport réels, démarrer le service en mode pilote, vérifier `list/status` par WPF et SCM, puis tenter un cycle complet. Corréler les identifiants distincts et les horodatages du client, service, noyau, relais et Web Admin ; vérifier la disparition de la session après révocation. Conserver le checkpoint qualifié et en prendre un nouveau avant installation du pilote.
