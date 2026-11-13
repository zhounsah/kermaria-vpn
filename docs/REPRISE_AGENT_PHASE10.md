# Kermaria VPN ÔÇö dossier de reprise pour le prochain agent

## Prévol réel de la VM de qualification — signature et pose arrêtées

Le [prévol en lecture seule du 3 novembre](../lab/evidence/phase10-realdata-trial/ndis-qual-readonly-20261103.md) confirme la VM cible, ses deux checkpoints existants, la configuration de test de l'invité, le paquet exact `572a00b` et le certificat de signature de test dans `LocalMachine\My`. Le SYS garde le SHA-256 `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E`. Le CAT est encore `NotSigned` ; le certificat n'est pas présent dans `LocalMachine\Root` ni `LocalMachine\TrustedPublisher`. Une tentative de signature antérieure a été refusée par le contrôle de sécurité de l'outil ChatGPT selon l'utilisateur : ce prévol n'a tenté ni autre voie de signature, ni approbation locale, ni installation ou chargement. Aucun miniport Kermaria n'a été observé en PnP. La procédure d'administration approuvée pour lever ce contrôle, puis la vérification du retour arrière des checkpoints, sont les prochains prérequis. **Phase 10 EN COURS.**

## Raccordement service et instrumentation — qualification Windows toujours absente

La [remise de qualification NDIS](../lab/evidence/phase10-realdata-trial/ndis-qual-handoff-572a00b-20261103.md) assemble hors Git SYS/INF/CAT/PDB exacts `572a00b`, service autonome `8f812c9`, `msquic.dll` signé Microsoft et binaires serveur/CRL de la recette synthétique antérieure, avec SHA-256. Les formats KVB2, KPR1/KPH1, KVL1 et KVK1 sont compatibles en source et par empreinte avec le build figé ; les IOCTL sur ce SYS chargé restent à exécuter. La politique/certificats expirés sont exclus. La VM de qualification est prise en charge séparément. Aucun transfert, signature, installation ou chargement ici.

Dernier commit de source service : `8f812c9` ; dernière source pilote compilée : `572a00b`.

Le service actif utilise le même contrôle/FILE_OBJECT pour KVB2, KVA1, KPR1/KPH1, KVL1 et les IOCTL KVK1 TX_PULL/RX_PUSH ; l'identité PnP, l'organisation et la génération sont revérifiées dans le codec de données. Une dernière vérification locale de l'admission intervient juste avant les écritures QUIC et RX_PUSH. Les quatre étapes locales d'une trame sont corrélées par SHA-256, session, génération, epoch et numéro d'admission, dans une limite de 256 événements par session. Build du service Release et tests ciblés ACK/SCM codes 0, avec pilotes et QUIC doublés. Aucun SYS Windows n'a exécuté ce code ; la sémantique des traces est locale. La source pilote reste `572a00b` compilée, sans nouveau WDK. La [procédure du premier essai réel](PHASE10-NDIS-QUALIFICATION-PLAN.md) attend une signature et l'autorisation distincte de pose/charge. La VM jetable est préparée dans une autre conversation ; ici aucune opération Hyper-V ou checkpoint. **Phase 10 EN COURS.**

## État après correctif service `7f933c1` — qualification Windows toujours absente

Le pilote compilé demeure exactement `572a00b` ; aucun nouveau WDK n'a été lancé. Les opérations natives NDIS TX → TX_PULL → service → QUIC et QUIC → service → RX_PUSH → worker NDIS RX sont raccordées dans le code DATA_TRIAL, mais pas exercées avec un miniport chargé. `7f933c1` garde les KPH1 liés au propriétaire pendant KVR1, suspend les transferts jusqu'à KVR0 et révoque l'attente sur échec. Build .NET Release et tests ciblés `--phase10-ack-target` / `--phase10-service-03` : codes 0, sur doubles. Le [dossier de qualification jetable](PHASE10-NDIS-QUALIFICATION-PLAN.md) fixe prévol, signature acceptée, checkpoint, installation, instrumentation, Verifier et rollback ; aucune de ces opérations n'a été exécutée. Le verrou immédiat est une signature acceptée et une autorisation distincte pour le paquet exact dans une VM jetable, puis la preuve de composition SCM/NDIS/QUIC et d'indication RX réelle. CLIENT-B reste inchangé. **Phase 10 EN COURS.**

## Build et paquet exacts `572a00b` — qualification Windows toujours absente

La source pilote `572a00b3eae97eb5f9bc478d480680e4a2f163bf` a été compilée dans KVP-WDK-BUILD-LAB en DATA_TRIAL Debug/Release x64, codes 0, zéro avertissement et erreur. L'archive Git de 329 fichiers et les quatre SYS/PDB ont été vérifiés par SHA-256 dans la VM et sur RDC-07. Le gate DATA_TRIAL rend 0 avec `TrialBuild=PASS_LOCAL_AND_GUEST_HASH_MANIFEST` ; standard/candidat sont périmés. Le paquet INF/SYS/CAT non signé issu du SYS Release passe InfVerif et Inf2Cat, codes 0. Voir [build](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-572a00b-01/README.md) et [paquet](../lab/evidence/phase10-realdata-trial/package-p10-final-package-572a00b-01/README.md). Aucun pilote n'a été signé, installé ou chargé. Les tests NDIS Windows, Connected, Ethernet A ↔ B, ARP et ICMP VPN restent absents. **Phase 10 EN COURS.**

## Jalon PREPARE → ARM → COMMIT → ACTIVE `572a00b` — état du code avant build

La source DATA_TRIAL `572a00b3eae97eb5f9bc478d480680e4a2f163bf` relie les réservations KPR1 aux échantillons KPH1 des deux tâches du service. KVL1 vérifie les ressources TX/RX, le propriétaire et le bail sous le verrou d'admission, puis commet le propriétaire avec une échéance par direction et produit KVL0 (80 octets) seulement si le commit réussit. KVC1 annonce cette capacité dans le profil DATA_TRIAL. Les IOCTL TX_PULL/RX_PUSH et le TX NDIS natif demandent ensuite un effet typé du propriétaire courant. L'expiration d'une direction ferme le lien par timer ; KPC1, KVX1, CLEANUP et Pause ferment la publication et empêchent la réadmission de l'ancien propriétaire. Le service SCM dispose d'une option explicite `KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY`, distincte de la sonde de présence, qui utilise KVB2 et le transport QUIC réel, attend l'ACK validé avant de lancer les deux pompes de données et cesse d'attester un IOCTL bloqué plus d'une seconde.

Les [preuves ciblées](../lab/evidence/phase10-realdata-trial/prepare-arm-commit-active-20261103.md) établissent un ACK positif et une révocation **sur bancs locaux**. Le banc de dispatch simule le propriétaire ; le banc propriétaire exerce séparément le vrai code de commit, d'expiration et d'indication. Aucun test ne charge le miniport dans Windows ou ne valide leur composition sous NDIS réel. Les compteurs de trames décrivent des étapes locales, pas une livraison distante. Le dernier build EWDK `b14808b` ne couvre pas `572a00b` : figer puis compiler cette source une seule fois, collecter Debug/Release, INF/CAT et gate, avant toute demande groupée de signature/installation/chargement avec checkpoints actuels. CLIENT-B conserve Secure Boot actif sans accès Hardware Developer Center ; aucune protection ne doit être modifiée. **Phase 10 EN COURS : aucun Connected, ARP, ICMP ou Ethernet Windows A ↔ B prouvé.**

## Jalon KPH1 `f1089ec` et sérialisation `c5684d3` — ACK toujours refusé

Les workers TX/RX du service émettent KPH1 après KPR1 puis toutes les 100 ms tant qu'ils vivent. Le noyau exige le même claim, FILE_OBJECT, bail, epoch et génération ; les deux observations doivent dater de moins d'une seconde. KPC1, KVX1 et CLEANUP effacent ces observations ; Pause et bail expiré font refuser le prochain KPH1. Une option SCM `KVPN_LAB_SESSION_PRESENCE_PROBE=LAB_ONLY` utilise les vrais fournisseurs KVB2 et QUIC pour cette seule sonde, avec un refus explicite de tout ACK. [Code, tests et limites](../lab/evidence/phase10-realdata-trial/service-pump-reservation-20261103.md).

**Phase 10 EN COURS.** KPH1 n'est pas une preuve d'IRP TX_PULL pendante ni de livraison QUIC. KVL1 et les transitions KPC1/KVX1/CLEANUP partagent désormais un verrou d'admission par FILE_OBJECT ; KVL1 refuse aussi une fermeture, une révocation ou un état terminal déjà engagé. Les courses ciblées à doublures passent, sans qualification Windows. Le refus `data_paths_ready=0` et les portes TX/RX fermées restent obligatoires : le service échantillonne des tâches présentes avant le lancement effectif des pompes de données et ne prouve pas encore les IOCTL TX_PULL/RX_PUSH. KVC1 n'annonce pas KVL0, le SCM normal reste fermé, aucun Connected ni Ethernet Windows. `c5684d3d6cd642119a7ff9f716bd2cfb5adacba0` est la dernière source WDK ; aucune compilation de cette source, signature ou installation. La campagne unique reste à lancer après stabilisation du datapath qualifiable.

## Jalon service KPR1/KPC1 après `1a6fd2f` — réservation par worker, admission fermée

Chaque tâche TX/RX de `PreparedFramePumpsLab` appelle maintenant KPR1 sur le même contrôle/FILE_OBJECT, avec nonce de bail, LUID, génération et epoch vérifiés, avant de signaler sa réservation. Le chemin d'arrêt du service déclenche KPC1 avec le nonce conservé jusqu'au drainage, même si KVX1 a déjà révoqué le bail local. Une réservation refusée ou bloquée empêche KVL1 ; les tâches ne commencent les données qu'après ACK. [Tests ciblés et limites](../lab/evidence/phase10-realdata-trial/service-pump-reservation-20261103.md).

Cette réservation reste **distincte d'une preuve noyau de disponibilité durable** : KPR1 est synchrone, aucun IRP pendant ne représente les workers, et le noyau ne possède pas de producteur sûr pour `pumps_ready`. KVC1 n'annonce pas KVL0 ; l'entrée SCM réelle reste fermée par ses gardes, KVL1 positif et Connected restent impossibles. La dernière source pilote demeure `fc97886`, non compilée sous WDK ; aucun nouveau build ni installation. Phase 10 EN COURS.

## Jalon pré-admission `fc97886` — source pilote non compilée

KPR1/KPC1 enregistrent puis annulent deux réservations logiques TX/RX sur le claim, le bail, le FILE_OBJECT et l'epoch exacts. Le [test ciblé](../lab/evidence/phase10-realdata-trial/recovery-kvb2-20261103.md) passe sous ASan/UBSan : les deux directions existent avant KVL1, l'annulation est terminale, aucun ACK ni transfert ne résulte de cet enregistrement. La preuve durable des workers et l'attestation QUIC manquent ; `pumps_ready=0`, KVC1 n'annonce pas KVL0, le service SCM et les données restent fermés. Cette source n'a pas de build WDK. Phase 10 EN COURS.

## Jalon du 3 novembre 2026 — réconciliation `9732d9b`, sources non recompilées

Le [bind de récupération KVB2](../lab/evidence/phase10-realdata-trial/recovery-kvb2-20261103.md) lie un claim exclusif et un accusé KBR0 au même FILE_OBJECT ; le service possède le codec et une façade de récupération atomique. `973b72c` répare le banc local de transfert de claim ; `9732d9b` ferme la course KVA1 contre KVB2 en cours. Les tests C ASan/UBSan et .NET à doublures passent après correction de leurs erreurs de fixture. **Le SCM réel reste sur les fournisseurs indisponibles, `pumps_ready` n'a aucun producteur, KVC1 n'annonce pas KVL0, TX/RX et Connected restent fermés.** Le build WDK de `b14808b` ci-dessous est antérieur à la nouvelle source pilote `9732d9b` : il ne la qualifie pas. Aucun WDK, pilote signé/installé/chargé, NDIS Windows ou Ethernet VPN nouveau à ce jalon. La validation QUIC inter-VM demeure synthétique et séparée.

## Jalon du 3 novembre 2026 — source `b14808b` compilée

L'[audit Astra de Pause](AUDIT_NDIS_PAUSE_2026-11-03.md) a été intégré sous `fbd00f6` après revue des cinq fichiers et test ciblé ASan/UBSan code 0. La sentinelle asynchrone est conservée : l'ordre physique retour PENDING/complétion n'est plus un prérequis de conception non documenté, mais l'acceptation sous NDIS Windows reste à qualifier. `ee66c02` ajoute un commit interne du tuple exact et un KVR1 actif ; `b14808b54a7fb6f99e8ed05acb429bd06dc47f48` prépare le handler KVL1 et le codec ACK KVL0 80 octets. **`recovery_ready` n'a aucun producteur, KVC1 n'annonce pas KVL0, le service SCM et les IOCTL TX/RX restent fermés.** Les tests C à doublures couvrent commit/rejeu, effet ancien après renouvellement, révocation, Pause, CLEANUP, absence d'ACK partiel et maintien du refus de données. Le [build EWDK exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-b14808b-01/README.md) Debug/Release et le [paquet INF/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-b14808b-01/README.md) passent, sans signature ni installation. Gate DATA_TRIAL code 0 ; standard/candidat périmés.

**Phase 10 EN COURS.** Une primitive noyau de réconciliation après crash SCM, liée au claim et au drainage réel, reste nécessaire avant ACK positif. La disponibilité des pompes TX/RX ne peut pas être déduite des seuls flags IOCTL. Connected, trames NDIS Windows, ARP, ICMP et résilience réelle ne sont pas prouvés. CLIENT-B conserve Secure Boot actif sans accès Hardware Developer Center ; aucun chargement compatible et autorisé du paquet non signé. Les checkpoints A/B sont antérieurs à l'état réseau actuel. La preuve QUIC synthétique inter-VM reste distincte. Aucun travail SaaS/générique n'a été engagé ; Kermaria VPN reste l'édition interne, la future marque devant partager le moteur sans partager identité, domaine, console ni distribution.

## Jalon précédent du 3 novembre 2026 — source `620e8b0` compilée

La branche `lab/p10-realdata-trial-01` intègre `620e8b0fd6835e1fb2bb0d04f8da435a4b85e381`. Les producteurs TX natif, TX_PULL, RX_PUSH et le worker RX portent des références d'effet typées et numérotées, avec des pins indépendants ; les branches de données restent inertes. Les [tests à doublures et leurs limites](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md) couvrent notamment ancien claim/numéro, fermeture, expiration, révocation et ordre inversé des workers. Le [build EWDK exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-620e8b0-01/README.md) Debug/Release a rendu 0 avec zéro avertissement/erreur et 329 fichiers vérifiés ; le gate DATA_TRIAL et son selftest passent. Le [paquet INF/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-620e8b0-01/README.md) passe InfVerif/Inf2Cat, sans signature ni installation. Le service a un parseur cible d'ACK strict (`5fa5f22`) et une barrière de reprise SCM avant ouverture du contrôle/QUIC (`9de82cf`), testés avec doubles. Son entrée reste fermée faute d'ACK et de protocole noyau de réconciliation.

**Phase 10 EN COURS.** KVL1/ACK/Admit, les IOCTL de données, le TX natif, Connected et le service SCM restent fermés. Le [contre-exemple Pause](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md) montre sous ordonnanceur double un `NdisMPauseComplete` direct du dernier TX avant le retour physique `PENDING` ; l'ordre Windows réel n'est pas qualifié. Halt pendant Pausing reste une hypothèse, sans deadlock Windows démontré. La [reprise SCM](../lab/evidence/phase10-realdata-trial/service-integration-03.md) exige une réconciliation et un drainage attestés par le noyau, indisponibles. Aucune trame NDIS Windows, ARP ou ICMP VPN n'est prouvée ; la preuve QUIC inter-VM reste synthétique et distincte. CLIENT-B a Secure Boot actif et aucun accès Hardware Developer Center n'est disponible selon l'administrateur ; aucune voie autorisée pour charger ce pilote non signé. Une future signature, installation ou charge exigerait une autorisation distincte et des checkpoints à jour. Aucun changement HOME.BZH.

## Point de décision au 3 novembre 2026 — source `dc0de1e` (historique)

Dernière source pilote intégrée : `dc0de1e69e95fc8dc6d0f27abf6ba6440fd468bf`. Elle prolonge conjointement le bail et le propriétaire préparé, sans ouvrir l'admission. Les tests de concurrence sous doublures C et ASan/UBSan sont consignés dans [la preuve NDIS](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md). Le [build EWDK exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-dc0de1e-01/README.md) Debug/Release a passé avec codes 0 et zéro avertissement/erreur, 324 fichiers vérifiés, SYS/PDB et binlogs archivés. Gate et selftest code 0. Le [paquet INF/SYS/CAT](../lab/evidence/phase10-realdata-trial/package-p10-final-package-dc0de1e-01/README.md) passe InfVerif/Inf2Cat mais reste non signé.

**Phase 10 EN COURS.** KVL1, ACK, TX/RX, Connected et le service SCM restent fermés ; aucune trame NDIS Windows, ARP ou ICMP VPN n'a été démontrée. La course PauseComplete/PENDING et le cycle de vie sous Windows réel ne sont pas qualifiés. CLIENT-B garde Secure Boot actif ; l'administrateur ne dispose pas de Microsoft Hardware Developer Center et interdit de désactiver les protections. La signature, l'installation et le chargement demandent aussi une autorisation distincte. La recette synthétique QUIC inter-VM antérieure demeure valide, distincte du tunnel NDIS. Les checkpoints A/B précèdent la configuration réseau actuelle. Les jalons ci-dessous sont historiques.

## Point de décision avant 02:00, 3 novembre 2026 (historique)

Dernière source pilote intégrée : `79c9df3a90017e0f535e7f2e7f1b59f3b8d6e60c`. Le tuple inerte du propriétaire, les références TX/RX numérotées, la fermeture de KVR1 après préparation et l'expiration sans trafic ont été testés sous doublures C. [Preuve NDIS](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md). La [compilation DATA_TRIAL exacte](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-79c9df3-01/README.md) Debug/Release a rendu 0 avec zéro avertissement/erreur ; le gate passe pour cette source. [INF/CAT non signés](../lab/evidence/phase10-realdata-trial/package-p10-final-package-79c9df3-01/README.md) : InfVerif et Inf2Cat codes 0. Aucun pilote signé, installé ou chargé.

**Phase 10 EN COURS.** Le nouveau tuple n'est ni activé ni utilisé par KVL1. Le renouvellement conjoint positif bail/propriétaire, le raccordement des producteurs TX/RX, l'ACK versionné et la qualification PauseComplete/PENDING restent absents. Le service SCM et les données restent fermés. Aucun Ethernet Windows, ARP ou ICMP VPN. La recette QUIC synthétique inter-VM antérieure reste validée et distincte. B conserve Secure Boot actif sans accès Hardware Developer Center selon l'administrateur ; aucune voie autorisée de chargement du paquet non signé. Les checkpoints A/B sont antérieurs au réseau actuel.


## Jalon du 3 novembre 2026 — correctif CLEANUP et build source exacte

Le dernier commit de source pilote est `e2a8b1ca2bf6e6990bbb115c09fa864d57d8bcba`. Il révoque la session et le propriétaire de lien avant l'attente de rundown de CLEANUP, supprimant une fenêtre où les workers RX pouvaient encore voir une session publiée. Le scénario adverse ciblé passe sous WSL ; voir [l'analyse NDIS](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md). Le [build EWDK DATA_TRIAL exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-e2a8b1c-01/README.md) Debug et Release a réussi, codes 0, zéro avertissement/erreur, SYS/PDB et binlogs vérifiés. Le [paquet non signé](../lab/evidence/phase10-realdata-trial/package-p10-final-package-e2a8b1c-01/README.md) a passé InfVerif et Inf2Cat. Gate DATA_TRIAL et selftest : codes 0 ; standard/candidat périmés. Le service a aussi intégré `0c918fd`, drainage simultané des deux directions IPC, testé avec doubles.

**Phase 10 EN COURS.** Le [contrat ACK cible](../windows/driver/KVL1-ACK-RESERVATION-LAB.md) est une proposition, non implémentée. KVL1, TX/RX et Connected restent fermés ; aucun Ethernet Windows, ARP/ICMP VPN ou résilience NDIS réelle. La signature, l'installation et le chargement ne sont pas autorisés. CLIENT-B a Secure Boot actif et l'administrateur n'a pas d'accès Hardware Developer Center. Les checkpoints visibles de A et B datent d'avant le réseau de contrôle actuel ; voir [inventaire en lecture seule](../lab/evidence/phase10-realdata-trial/private-inventory-20261103.md). Les sections suivantes restent historiques.

## Jalon du 3 novembre 2026 — build WDK courant et paquet non signé

Branche `lab/p10-realdata-trial-01`. Dernier commit de source WDK : `8fab7177f9d5d9b2f3990ca14fbd1e9cb2b98830`. Le [build DATA_TRIAL exact](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-8fab717-01/README.md) Debug et Release x64 a réussi dans la VM EWDK : codes 0, zéro avertissement/erreur, 321 fichiers de source comparés, SYS/PDB et journaux/binlogs vérifiés entre invité et RDC-07. Le gate DATA_TRIAL et son selftest rendent 0 pour cette source ; les variantes standard/candidat restent périmées. Le [paquet distinct](../lab/evidence/phase10-realdata-trial/package-p10-final-package-8fab717-01/README.md) a passé InfVerif et Inf2Cat, codes 0 ; son SYS et son CAT restent non signés, hors Git et hors des VM clientes.

Les correctifs NDIS `81d8a83` et `8fab717` ferment le TX sans consommateur et révoquent l'observateur de bail terminal. Les correctifs service `423ea8b` et `69b1d8c` lient le profil PnP à KVP3 et garantissent une fermeture QUIC partagée avant reprise ; les tests de perte QUIC sur loopback ont utilisé un pilote simulé. [Preuve NDIS](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md) et [preuve service](../lab/evidence/phase10-realdata-trial/service-integration-03.md). Aucun ACK noyau versionné sûr ni recovery fence n'existe pour ouvrir KVL1 ; le datapath et Connected restent fermés. Aucun ARP/ICMP VPN, cycle de vie sous NDIS réel ou signature/installation/chargement n'est prouvé. La VM B a Secure Boot actif et l'administrateur ne dispose pas de Hardware Developer Center ; ne pas désactiver la protection pour essayer le paquet. La campagne QUIC inter-VM synthétique précédente est acquise et séparée de ce résultat.

Les jalons historiques ci-dessous conservent leur contexte et leurs dates ; leurs mentions de build « courant » ne remplacent pas ce jalon.


## Jalon d'intégration du 2 novembre 2026 — source WDK actuelle compilée

La branche expérimentale intègre `81d8a83` (pilote) et `423ea8b` (service).
Le pilote corrige la révocation lors d'une régression d'horloge, le Stop de
session et le refus du TX natif DATA_TRIAL sans consommateur prouvé. Le service
lie le profil PnP à l'identité KVP3 (MAC, organisation, hub, port, VLAN et
session), prépare les deux pompes et conserve ses ressources pendant le
drainage. Les tests locaux et QUIC loopback documentés par les deux agents
passent ; [NDIS](../lab/evidence/phase10-realdata-trial/ndis-integration-03.md),
[service](../lab/evidence/phase10-realdata-trial/service-integration-03.md).

La source pilote exacte `81d8a8351ca24e8cba65391bbd1ddd8f3de9839b`
a été compilée en DATA_TRIAL Debug et Release dans la VM WDK privée : deux
codes 0, zéro avertissement/erreur, SYS/PDB et binlogs comparés par SHA-256
entre invité et RDC-07. Le [dossier de preuve](../lab/evidence/phase10-realdata-trial/wdk-p10-final-ndis-81d8a83-02/README.md)
contient le manifeste et les journaux. Le gate DATA_TRIAL retourne 0 pour
la source `81d8a83` ; le build standard/candidat historique demeure périmé.
Le nouvel INF DATA_TRIAL, [prévalidé par InfVerif et Inf2Cat](../lab/evidence/phase10-realdata-trial/trial-inf-preflight-20261102/README.md),
est un changement de source de paquet ultérieur : le gate du HEAD courant
redevient `MISSING_FOR_CURRENT_SOURCES` jusqu'à la compilation finale. Les
SYS sont non signés, hors Git et jamais installés.

**Phase 10 toujours EN COURS.** KVL1 ne donne pas d'ACK noyau sûr ; Admit,
TX_PULL/RX_PUSH et le TX natif DATA_TRIAL restent fermés. Le service SCM refuse
l'entrée avant KVA1. A dispose d'un ancien miniport candidat ; B n'a aucun
miniport Kermaria et son Secure Boot est actif. Aucun Connected, ARP ou ICMP
VPN n'est prouvé. La signature, l'installation et le chargement exigent une
autorisation distincte après un paquet fonctionnel et des checkpoints actuels.
L'administrateur a confirmé ne pas avoir d'accès Microsoft Hardware Developer
Center ; avec Secure Boot actif sur B et l'interdiction de le désactiver,
aucune voie autorisée de chargement du pilote actuel dans cette VM n'est
établie. [Détail de qualification](PHASE10-NDIS-QUALIFICATION-PLAN.md).
Les paragraphes historiques ci-dessous décrivent leurs dates propres et ne
remplacent pas ce jalon.

## Jalon inter-VM du 2 novembre 2026 — QUIC synthétique validé, NDIS ouvert

Sur `lab/p10-realdata-trial-01`, la campagne `p10-synth-20261102-a1` a réellement établi deux sessions QUIC/KVP3 authentifiées depuis A et B vers `KVP-P10-SERVER`, sur `198.18.10.1:4433` et `198.18.20.1:4433` exclusivement. Sous le même run `ABABA9A6543446352E702DA41CD27C5C`, A a reçu 118 trames synthétiques identiques attendues de B et B en a reçu 117 de A, avec zéro autre trame. Le serveur a journalisé les deux ports admis et leur fermeture. Les contrôles directs A↔B sur les réseaux de contrôle ont échoué. [Preuves et empreintes](../lab/evidence/phase10-realdata-trial/intervm-quic-20261102-a1/README.md).

L'utilisateur a ensuite autorisé le transfert par l'agent. Le dépôt a suivi le manifeste privé avec comparaison SHA-256 dans chaque invité. La dépendance Windows `msquic.dll`, absente de la première publication autonome, a été déposée et la publication corrigée (`1423fff`). Après les essais, le serveur et l'hôte CRL ont été arrêtés ; sockets, règles de pare-feu, certificats importés et fichiers temporaires de la campagne ont été retirés. Les journaux sont archivés. Toute nouvelle recette exige une nouvelle politique et de nouveaux certificats : la politique de cette campagne expire le 2 novembre à 23:08:06 UTC. Les mentions historiques « non livré » ci-dessous décrivent l'état antérieur à ce jalon.

La phase 10 **n'est pas terminée** : les trames étaient générées par le banc, sans miniport NDIS. Aucun driver DATA_TRIAL récent n'a été compilé par EWDK depuis `24a9b7e`, signé, installé ou chargé. KVL1/Admit et les IOCTL de données demeurent fermés ; ni lien Connected ni ARP/ICMP via interfaces VPN. [Revue NDIS ciblée](../lab/evidence/phase10-realdata-trial/ndis-review-02.md). Ne pas assimiler la recette QUIC au tunnel Windows.

## Reprise intégrée au commit `0cd203f`, 2 novembre 2026

Correctif pilote additionnel après la remise manuelle : `KvpShutdown` coupe, pour l'arrêt normal DATA_TRIAL, le propriétaire de lien et la session candidate ; bugcheck reste sans travail à IRQL élevé. Les tests locaux de branchement et de refus des données passent, mais aucun nouveau WDK ni test Windows de ce code. L'admission reste fermée.

Voie approuvée par l'administrateur pour la recette synthétique : **dépôt manuel des fichiers et comparaison SHA-256 dans chaque VM**, sans transfert par l'agent. Le [paquet local protégé](../lab/evidence/phase10-realdata-trial/manual-handoff-p10-synth-20261102-a1.md) contient les deux EXE serveur/CRL intégrés, le client autonome, une CA et politique éphémères, deux PFX clients distincts et un manifeste privé. La politique expire le 2 novembre à 23:08:06 UTC ; ne pas l'utiliser après cette heure. Aucun fichier n'a encore été posé en VM. Cette décision n'autorise pas le pilote NDIS.

Après `8af0610`, les deux EXE Windows serveur/CRL ont été recompilés depuis la branche intégrée et ont passé les essais mTLS/KVP3/CRL locaux, y compris B avec CDP A indisponible. Empreintes et commandes dans [la preuve](../lab/evidence/phase10-realdata-trial/server-integrated-build-8af0610.md) ; le [manifeste](../lab/interop/phase10-recette/MANIFESTE-LIVRAISON-LAB.md) pointe vers ces binaires. Ils ne sont pas dans les VM. Après l'arrêt demandé de RDC-07, le worktree du sous-agent NDIS a été trouvé propre à `ff03dee` ; aucun changement interrompu n'était à reprendre. Le sous-agent n'est plus disponible après redémarrage.

Les trois worktrees de sous-agents ont été intégrés par commits traçables sur `lab/p10-realdata-trial-01`, sans mutation de `main`. Derniers changements : le pilote `3439b0f` retient les effets RX jusqu'au retour de l'indication NDIS ; le client `0cd203f` conserve une quarantaine de session après KVA1/KVX1 ou drainage non confirmé et ferme la reprise SCM faute de réconciliation noyau. Les vérifications demeurent locales, à doublures. `KvpLinkOwnerTrialAdmit` et les IOCTL DATA_TRIAL restent fermés. La course éventuelle de `NdisMPauseComplete` avant le retour `PENDING` de `MiniportPause` est toujours à résoudre ; aucun build EWDK de ces sources n'existe.

Le client synthétique autonome a été republié depuis `0cd203f` et son `--self-test` exécuté avec code 0 : SHA-256 `9400CB58D58733A115F48FA52293186DDF413F9BBEE305A8ACBFB486D72C0398`, [preuve](../lab/evidence/phase10-realdata-trial/client-harness-republish-0cd203f.md). Toute mention du hash `9E11D5E5…` ci-dessous décrit l'ancien binaire et ne constitue plus le candidat courant. Le [manifeste](../lab/interop/phase10-recette/MANIFESTE-LIVRAISON-LAB.md) pointe vers la nouvelle empreinte. Aucune livraison VM ni session QUIC entre les trois VM, aucun pilote DATA_TRIAL signé/installé et aucune trame NDIS A/B n'ont été obtenus. Le transfert de configuration refusé antérieurement n'a pas été retenté ; la voie retenue depuis est un dépôt **manuel par l'administrateur**, encore à exécuter et à vérifier.

## Actualisation du 2 novembre 2026 — CRL et révocation

La branche expérimentale intègre désormais l'hôte HTTP CRL Windows autonome (`d29d89d`, `303d8d0`) et la révocation du propriétaire de lien à la dépublication de session (`e8750ba`). Le [test Windows local du binaire CRL intégré](../lab/evidence/phase10-crl-rust-host/integration-303d8d0.md) et le [test C à NDIS simulé de révocation](../lab/evidence/phase10-realdata-trial/link-revoke-integration-2026-11-02.md) passent. L'hôte CRL n'a pas été exécuté dans la VM Server 2025 ; l'état de lien actif du test C est injecté, car l'admission réelle reste interdite. L'IOCTL de lecture KVE1 (`bc56a6d`) expose seulement un instantané périssable de l'epoch, de la génération et de l'échéance ; KVL1 refuse toujours l'admission. Le client .NET prépare les codecs KVE1/KVL1 et les pompes (`f8d8e84`) mais le service SCM reste fermé. Aucun nouvel EWDK, signature, installation, transfert, QUIC inter-VM ou tunnel NDIS n'a été effectué. Vérifier `git log` et `git status` avant d'utiliser les mentions de commit de cette page.

## Reprise prioritaire après intégration du 2 novembre 2026

Un client de recette QUIC synthétique Windows x64 autonome a été publié localement au commit `83ffd99` (`ef728b4` archive la preuve) ; SHA-256 `9E11D5E5437ADC376969D40C026722EC14E2A123D31F07DB8C088AFFC7ED299E`. Son `--self-test` a rendu 0 sans réseau ni certificat. Il n'a pas été livré dans A/B ([preuve](../lab/evidence/phase10-realdata-trial/client-harness-publish-2026-11-02.md)).

Le serveur `2c8d391` présente désormais un certificat par écoute avec le CDP propre à chaque segment et peut exiger une CRL des certificats clients. Les bancs Windows locaux intégrés mTLS/KVP3 passent, y compris B avec CDP A inaccessible ([preuve](../lab/evidence/phase10-split-cdp/integration-2c8d391.md)). Le binaire Release récent a SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. Ni ce binaire ni les certificats n'ont été transférés dans les VM ; aucun QUIC inter-VM n'est validé.

Depuis `42ce527`, une barrière ferme la réadmission pendant KVX1/CLEANUP et ne se libère à CLOSE qu'après drainage vérifié ; faute de preuve elle met l'instance en quarantaine. Le client `205258b` conserve ses certificats jusqu'à la fermeture complète du transport après un drainage différé. Les deux changements passent leurs tests locaux ; aucun chemin `Connected` ou données n'est ouvert. Le point client à corriger avant activation est la libération actuelle de `SessionOwnership` si le KVX1 final échoue ; voir [revocation pilote](../lab/evidence/phase10-realdata-trial/link-revoke-integration-2026-11-02.md) et [durée de vie client](../lab/evidence/phase10-realdata-trial/client-readiness-integration-2026-11-02.md).

KVX1 attend maintenant un propriétaire de lien inactif et déconnecté avant succès (`b84e6b6`) ; les tests locaux sur doubles passent. La vérification reste un instantané, qui ne peut pas encore exclure une admission concurrente si l'on ouvrait `Admit`. Voir la [preuve intégrée](../lab/evidence/phase10-realdata-trial/link-revoke-integration-2026-11-02.md).

Le travail du client Windows `10c8543` prépare l'ordre KVE1 → pompes → KVL1 → ACK ; un IOCTL sans ACK reste refusé et le service SCM réel est bloqué avant bail. Le test .NET et les compilations interop passent après correction du glob `d6482f4` ([preuve](../lab/evidence/phase10-realdata-trial/client-readiness-integration-2026-11-02.md)). Aucun service n'a été installé pour cet essai.

Depuis l'actualisation ci-dessus, `43ae5b3` vérifie dans la même section protégée la liaison KVL1, la session, l'epoch et le bail. Les [tests locaux](../lab/evidence/phase10-realdata-trial/link-revoke-integration-2026-11-02.md) passent ; le résultat reste un instantané et l'admission demeure refusée.

- Branche expérimentale `lab/p10-realdata-trial-01`, à vérifier par `git status` avant la suite. `main` demeure séparé et conserve trois éléments RX non suivis. Les commits intégrés de cette reprise sont `044241a`, `d39c73b`, `67f059c`, `836686a`, `37de338`, `35bc34d`, `aa2f84e`, `38d1863`, `40c0652`, `a620142`, `b4d7a27`, `069c993`, `7d631ff`, `58a083c`, `9254f21`, `7f83b72`, `5bf5734`, `a6b24de`, `ca510ca`, `8e0ac15`, `231618d`, `b33988a` et `5e37f91`, puis les mises à jour documentaires ultérieures de cette branche.
- **Dernier build DATA_TRIAL prouvé : source `24a9b7e`, pas les sources actuelles.** Debug/Release EWDK code 0, non signés et non installés ; [preuve](../lab/evidence/phase10-realdata-trial/wdk-24a9b7e-04/README.md). Le code pilote intégré ajoute une garde fail-closed après `KVA1` : `TX_PULL` et `RX_PUSH` refusés en mode DATA_TRIAL. Le gate courant signale `STALE_FOR_CURRENT_SOURCES`/`MISSING_FOR_CURRENT_SOURCES`. Ne pas réutiliser les SYS antérieurs pour la source nouvelle.
- Aucune admission réelle du lien : le modèle `KvpLinkAdmission` n'a toujours pas de contrat de readiness connecté au service ni de sérialisation/rundown **Windows** prouvés des indications avec Pause/Halt. Le propriétaire de lien périodique (`b4d7a27`, `7d631ff`) est instancié et suit Initialize/Pause/Restart/retrait/Halt ; `5e37f91` compte ses indications dans Pause et diffère la complétion si le lien est le dernier travail, avec tests sur faux NDIS. **Aucun chemin n'appelle Admit** et la fonction d'admission refuse systématiquement (`9254f21`). L'IOCTL KVL1 (`a6b24de`, `ca510ca`) compare une assertion du service au bail, au handle, à l'instance et à son epoch, mais renvoie toujours `STATUS_ACCESS_DENIED` : ni session QUIC ni pompes ne sont prouvées. Le `candidate_data_ready` interne après `KVA1` n'est pas une attestation QUIC. Le service SCM réel reste fermé avant bail ; les tests .NET utilisent des doubles. [Contrats et suite à développer](../windows/driver/DATA-TRIAL-READINESS-LAB.md).
- Le serveur Rust récent est compilé et testé localement sur Windows, dont Ctrl+C, libération de deux sockets et révocation signée ; binaire SHA-256 `160D454841DD665F172AB4CBC455A2E1B8A552FEF7D9B39276837B8566F7FF71`. Dans la VM Server 2025, `config` est vide et seul l'ancien binaire `1ef6260` est présent ; aucun listener Kermaria. Le transfert du certificat public `ca.der` a été refusé auparavant par le contrôle de sécurité. Ne pas le contourner ; obtenir une voie de provisionnement autorisée avant toute recette inter-VM. La fixture nouvelle fournit une CRL signée et des CDP, validés en loopback Windows (`231618d`, [reproduction intégrée](../lab/evidence/phase10-crl-lab/integration-231618d.md)) ; accès réel depuis A/B et délai de B encore inconnus. [Relevé actuel](../lab/evidence/phase10-realdata-trial/server-baseline-2026-11-02.md), [manifeste](../lab/interop/phase10-recette/MANIFESTE-LIVRAISON-LAB.md).
- Le contrôle plane A/B↔serveur sur deux vSwitch `Private` a passé le 2 novembre en lecture seule, avec quatre ports et aucun forwarding ou route par défaut. Il ne mesure pas le VPN. A conserve le candidat PnP ancien, `Disconnected` ; B n'a pas de miniport. [Contrôle](../lab/evidence/phase10-realdata-trial/control-plane-2026-11-02.md), [baseline pilote](../lab/evidence/phase10-realdata-trial/driver-baseline-2026-11-02.md).
- **Ordre utile :** finir le contrat noyau/service et ses tests de durée de vie ; compiler la source pilote finale exacte une seule fois sous EWDK ; préparer paquet signé, checkpoints actuels, inventaires et retour arrière ; demander l'autorisation distincte de signature/installation/chargement ; provisionner le serveur par voie autorisée ; alors seulement qualifier NDIS et la recette A↔B. Aucun état `Connected`, ARP ou ICMP via VPN n'est revendiqué à cette reprise.

> **├Ç lire avant toute commande.** Ce fichier distingue les preuves r├®ellement obtenues, les sources compil├®es et les essais non effectu├®s. Mise ├á jour initiale : 1er novembre 2026.

## 0. Reprise du 1er novembre : durcissement RX access (code LAB_ONLY)

- Sur la branche lab/p10-realdata-trial-01, correction RX Ethernet access : 60..1514 octets, refus 802.1Q/802.1ad et indicateur IRQL NDIS ajuste.
- Le controle RX_PUSH candidat rejette ces trames avant staging ; standard/candidat normal restent sans permission de donnees.
- Tests WSL/GCC avec ASan/UBSan : RX unitaire, 12 modeles NDIS, controle candidat, resolver trial, RX worker, Pause et retrait PnP : code 0. Preuve : lab/evidence/phase10-realdata-trial/rx-access-2026-11-01.md.
- Le banc de retraite RX avait un stub de bail manquant ; ce stub de test refuse les admissions et le banc a ensuite passe.
- Le commit 3dd120d a passe les quatre builds WDK standard/candidat Debug/Release (0 erreur, 0 avertissement) et InfVerif (code 0). Preuve : lab/evidence/phase10c-wdk/p10-rxaccess-3dd120d-01/README.md.
- IMPORTANT : aucun build WDK DATA_TRIAL de ces nouvelles sources, aucune installation, aucun trafic Ethernet Windows. Reprendre la compilation exacte autorisee puis qualifier Pause/Halt/reentrance, pas les anciens tests PnP.

- Concurrence constatee a 16h30 CET : main est passe a 4c13f2e par un autre commit de demo UI (sans source pilote modifiee dans ce commit) ; notre branche trial reste independante et propre. Ne pas fusionner main implicitement.
- Dans KVP-P10-NDIS-TEST-01, releve de controle en lecture seule : ROOT\NET\0000 PnP OK et service KermariaVpnLab Running ; il s agit du candidat precedent, pas du DATA_TRIAL.
- Bilan source : correctif 3dd120d, archives WDK 708552b ; le commit de preuves n a pas modifie windows/driver.

**Reprise TX/OID :** le retrait TX_PULL n est plus comptabilise comme transmission reussie OID_GEN_XMIT_OK ; tx_service_handoff mesure uniquement la remise au service. Tests controles candidats et 12 modeles : code 0. Voir lab/evidence/phase10-realdata-trial/tx-service-handoff-2026-11-01.md. Aucune preuve de livraison distante ni de data-plane Windows.
- Build WDK exact du correctif TX 84a45f4 : standard et candidat Debug/Release = 0 avec 0 erreur/avertissement ; InfVerif 0. Preuves lab/evidence/phase10c-wdk/p10-txstats-84a45f4-01/README.md ; DATA_TRIAL toujours NON COMPILE sur ce commit. L essai de creation du lanceur trial precedent n a donne aucun nouvel artefact ; ne pas contourner une restriction d execution.

## 1. Objectif et p├®rim├¿tre

Objectif de la phase 10 : deux VM Windows 11 isol├®es qui ├®changent r├®ellement des trames Ethernet (ARP, puis ICMP 3/3 dans les deux sens) ├á travers le miniport NDIS Kermaria, le service Windows et le serveur Rust QUIC/TLS 1.3, **sans chemin r├®seau direct**. Aucun tunnel Windows A/B nÔÇÖa encore ├®t├® test├®.

Le projet est en Rust (hub L2, moteur QUIC, politiques Ed25519), C/NDIS (miniport WDK) et .NET 10 (agent SCM). Le banc logiciel KVP3 .NET/Rust a d├®j├á prouv├® lÔÇÖinterop├®rabilit├® et les politiques, **mais sans carte Windows NDIS comme source des trames**. Ne pas r├®p├®ter les anciens bancs comme preuve de r├®seau r├®el.

## 2. ├ëtat valid├® dans Windows

- H├┤te Hyper-V : `KERMARIA-SRV-01.home.bzh` ; VM cliente *uniquement de laboratoire* `KVP-P10-NDIS-TEST-01`, **UUID Hyper-V** `d581af1b-7270-4374-a5db-fe4f71283374` ; UUID **SMBIOS Windows** diff├®rent : `8D73FFA4-A138-4B68-9F42-E1D186FD6860`. Ne jamais confondre ces UUID.
- vSwitch `vSwitch-KVP-P10-NDIS-TEST` de type **Private**, sans production ; VM Windows 11 Pro 25H2, Secure Boot d├®sactiv├® seulement sur cette VM de test, TESTSIGNING actif, vTPM conserv├®, HVCI observ├® non actif.
- Pilote Windows install├® : **candidat PnP LAB_ONLY 0.0.1.3**, service noyau `KermariaVpnLab` Running, `ROOT\NET\0000` PnP OK, MAC `7E-40-3C-AF-22-8E`, GUID de carte stable. SHA-256 du **SYS install├® et sign├®** : `56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F`.
- Le service `KermariaVpnLabAgent` sous LocalSystem avec SID de service a r├®ussi les IOCTL KVI2/KVB1, le refus dÔÇÖune seconde liaison et les refus de donn├®es. `PASS ... data=Denied`. Il est actuellement arr├¬t├®.
- Driver Verifier OneBoot a d├®marr├® et red├®marr├® la carte candidate sans bugcheck/minidump observ├® ; **cela ne d├®montre pas la s├®curit├® des op├®rations TX/RX actives ni du teardown concurrent**.
- **Le lien Windows est `Disconnected` et les donn├®es sont refus├®es.** Aucune trame ├®mise/inject├®e via NDIS. Ni HVCI ni Windows Server 2025 qualifi├®s.

## 3. R├®f├®rences et checkpoints

- Checkpoint de r├®f├®rence : `BASELINE-WIN11-TESTSIGNING-NO-DRIVER`, UUID `337069f8-cbff-4877-a4c7-d77050be7217`.
- Checkpoint avant pilote initial : `PRE-PNP-A0462A2-AUTHENTICATED`, UUID `f1ac3eb5-0ea3-419e-97a6-da244a6ea565`.
- Checkpoint avant agent SCM : `PRE-SCM-KERMARIA-IPC-01`, UUID `c4b2afb4-999d-47a7-87e0-a51dd63bf0d9`.
- Checkpoint avant candidat 0.0.1.3 : `PRE-PNP-KVP-CANDIDATE-801DC78`, UUID `70ce3e23-541a-41cf-bb02-15e7a4e0b5e4`. Il est **ant├®rieur** ├á lÔÇÖinstallation candidate.
- Ne pas restaurer un checkpoint sans relever dÔÇÖabord PnP InstanceId, nom INF `oem*.inf`, hash SYS et r├®sultats dÔÇÖessais. Ne jamais supprimer un autre p├®riph├®rique r├®seau.

## 4. Git : o├╣ est le code, et quelle source a vraiment ├®t├® compil├®e ?

- D├®p├┤t principal RDC-07 : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN`. `main` ├á la derni├¿re v├®rification avant cette passation : `720e829` ; nÔÇÖa **pas** les modifications exp├®rimentales `DATA_TRIAL`.
- Worktree/branche distincte : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\p10-realdata-trial-01\source`, branche `lab/p10-realdata-trial-01`. **Utiliser ce worktree** plut├┤t que `git switch` directement dans le d├®p├┤t principal : la branche est d├®j├á extraite dans ce worktree.
- `9d45ebf` : premiers changements de resolver, sortie WDK DATA_TRIAL isol├®e et tests.
- `e19633a` : contr├┤le additionnel de la session `ACTIVE` non drainante et tests ; **ce code est post├®rieur au premier build WDK DATA_TRIAL**.
- `0bb7110` : archive les preuves du WDK DATA_TRIAL sur sources exactes `9d45ebf`, sans modifier les sources du pilote.
- Trois tests RX historiques non suivis existent **uniquement dans le working tree principal**, `windows/driver/tests/ownership_full_rx_pipeline_test.c`, `.sh`, `ownership_full_rx_stubs/`. Les pr├®server : ne pas faire `git clean -fdx` et ne pas les ├®craser.
- Avant de changer quoi que ce soit : ex├®cuter `git status --short --branch`, `git log -5 --oneline` et `git worktree list`. Adapter les r├®f├®rences si un autre agent a d├®j├á avanc├®.

## 5. VM WDK et compilation prouv├®e

- VM de construction : `KVP-WDK-BUILD-LAB` sur SRV-01, UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`, vSwitch Private `vSwitch-KVP-WDK-LAB`, **Secure Boot activ├®**. EWDK `26100.6584`, MSVC `19.44`, MSBuild `17.14`.
- Chemin de la copie WDK fig├®e dans lÔÇÖinvit├® : `C:\LAB_ONLY\wdk-p10-trial-9d45ebf-01\source\windows\driver`.
- Debug/Release du pilote **standard** et du **candidat normal** : 4 codes retour `0`, InfVerif `/w /v` `0` sur le commit `9d45ebf`.
- **DATA_TRIAL a ├®t├® r├®ellement compil├®** avec `KvpLabDataCandidate=true` et `KvpLabRealDataTrial=true` : Debug x64 `0`, Release x64 `0`, **z├®ro avertissement et z├®ro erreur** sur les sources `9d45ebf` ; `SignMode=Off`, **aucun pilote install├®**.
- SYS trial Release de 50 688 octets, SHA-256 `AAFFF98010DCD57D7909BA5A9492F77E28E0DE887814C3EB571EEA97A1670CB6`. SYS Debug SHA-256 `47F9E8DE630540A5E0BF345714617E71C1221F55C6D6EA6DF57969065498A257`.
- Journal complet, `.binlog`, codes et manifeste : `lab/evidence/phase10-realdata-trial/wdk-9d45ebf-01/` (sous la branche exp├®rimentale) ; voir `trial-manifest.json` et `README.md`.
- Le lanceur `trial-build.cmd` a ├®t├® initialement g├®n├®r├® avec des chemins interrompus par des retours ligne. **La copie archiv├®e dans les preuves est corrig├®e et r├®ellement ex├®cut├®e.** Ne pas r├®utiliser le batch malform├® dÔÇÖune autre copie.
- **Attention : le code `e19633a`/HEAD du trial comporte un contr├┤le de phase/session ajout├® apr├¿s ce build.** Compiler le commit final exact avant signature/installation et inscrire son SHA-256 dans une nouvelle preuve.
- **Nouvelle campagne sur `22e63b0` :** les quatre builds WDK standard/candidat Debug/Release et InfVerif renvoient encore tous `0`, confirm├® depuis la VM WDK. Preuve : `lab/evidence/phase10-realdata-trial/wdk-22e63b0-existing-modes.json`. **Le troisi├¿me build DATA_TRIAL de `22e63b0` n a pas ├®t├® r├®alis├®** : la commande de pr├®paration de son lanceur a ├®t├® bloqu├®e par les contr├┤les de s├®curit├® d ex├®cution ; aucun contournement. Cette distinction doit ├¬tre maintenue dans tout futur rapport.

## 6. Secrets et acc├¿s autoris├®s

- Depuis RDC-07, credentials DPAPI sous le profil Windows habituel : `%LOCALAPPDATA%\KermariaVPN\KVPBuild.cred.xml` (VM WDK) et `%LOCALAPPDATA%\KermariaVPN\KVPLabTest.cred.xml` (VM Windows 11). Utilisation : `Import-Clixml` sur RDC-07 puis PowerShell Direct **via** une session distante sur SRV-01.
- Ne jamais imprimer, copier dans Git ou envoyer par chat les identifiants ni les cl├®s priv├®es du certificat de signature de test. Si le fichier de cr├®dentials nÔÇÖest plus disponible/valide, demander ├á lÔÇÖutilisateur une saisie locale plut├┤t que supposer un mot de passe.
- Le certificat de test Windows et sa cl├® priv├®e non exportable sont confin├®s ├á la VM WDK ; la confiance publique est configur├®e seulement dans la VM de test. Ne jamais signer pour la production avec ce certificat.

## 7. Code critique ├á conna├«tre avant de changer TX/RX

- `windows/driver/ndis_data_candidate_lab.c` : le **candidat normal** retourne toujours `FALSE` dans `KvpAdapterCandidateResolve`, ce qui interdit les effets data.
- `windows/driver/ndis_adapter_trial_lab.inc` : **variante DATA_TRIAL uniquement**. Retourne une vue noyau si instance vivante, session publi├®e ACTIVE non drainante, claim et g├®n├®ration/epoch coh├®rentes, identit├® MAC, ressources pr├®sentes et adapter non en Pause/Halt.
- `windows/driver/KermariaVpnLab.vcxproj` : `KvpLabDataCandidate=true` et `KvpLabRealDataTrial=true` sont n├®cessaires pour cette troisi├¿me variante. Les sorties `LAB_ONLY_DATA_TRIAL` doivent ├¬tre distinctes des SYS standard/candidat.
- `windows/driver/ndis_skeleton.c` : `MiniportInitializeEx`, `MiniportPause`, `MiniportRestart`, `MiniportHalt`, `MiniportSendNetBufferLists`. NBL TX copi├®s en file sous admission, mais **le lien reste d├®connect├®**.
- `windows/driver/kvp_control_device_lab.c` : contr├┤le NDIS, v├®rification SID de service ├á chaque IOCTL, binding du `FILE_OBJECT`, bail et `KVP_IOCTL_TX_PULL_LAB` / `KVP_IOCTL_RX_PUSH_LAB`. La variante normale refuse ces op├®rations.
- `windows/driver/ndis_rx_worker_lab.c` : worker RX s├®par├® de lÔÇÖIRP et du contexte fichier ; cycle du propri├®taire, ticket de pause et file ├á v├®rifier sous Windows r├®el.
- `windows/driver/ndis_receive_lab.c` : `KvpRxIndicateCopy` utilise `NDIS_RECEIVE_FLAGS_RESOURCES`, ce qui autorise la r├®cup├®ration des NBL **apr├¿s le retour** de `NdisMIndicateReceiveNetBufferLists`, mais impose que toutes les indications soient termin├®es avant la fin de `MiniportPause`.
- `windows/driver/ndis_link_lab.c` : helper de notification `NDIS_STATUS_LINK_STATE` existant, **sans appelant**. Sans transition Connected fond├®e sur une admission KVP3 valide, Windows peut ne pas ├®mettre dÔÇÖARP/ICMP sur cette interface.
- `windows/client/Kermaria.Agent/LabServiceSession.cs` et `SessionOrchestratorLab.cs` : admission KVP3 via QUIC/TLS 1.3 ; le service ne doit jamais annoncer connect├® sans chemin data fonctionnel.
- C├┤t├® serveur : la d├®cision dÔÇÖorganisation/hub/port/MAC vient du serveur Rust apr├¿s politique Ed25519 ; le noyau v├®rifie le SID et le contexte dÔÇÖinstance, **pas** la signature de politique. Une donn├®e dÔÇÖIOCTL fournie par lÔÇÖutilisateur ne doit pas ├¬tre consid├®r├®e comme preuve dÔÇÖautorisation.

## 8. Risques NDIS ouverts ÔÇö ne pas les masquer

1. **Pause asynchrone :** chaque `NDIS_STATUS_PENDING` doit ├¬tre suivi dÔÇÖun seul `NdisMPauseComplete` apr├¿s le retour des envois, indications RX et ├®ventuels NBL retourn├®s par NDIS. ├ëviter la compl├®tion pr├®matur├®e et les r├®f├®rences lib├®r├®es.
2. **CLEANUP/KVX1/Halt r├®entrants :** une fermeture synchrone qui attend un worker ou une r├®ception encore dans sa propre pile peut cr├®er un deadlock. Les contre-exemples actuels sont SIMUL├ëS ; les reproduire/qualifier avec un pilote charg├® et Driver Verifier avant dÔÇÖaffirmer la s├╗ret├®.
3. **Dur├®e de vie des pointeurs :** le resolver nÔÇÖajoute pas de r├®f├®rence. Ses appelants doivent conserver une acquisition PnP/session authentique jusquÔÇÖ├á la fin de lÔÇÖeffet ; aucun pointeur `FILE_OBJECT` apr├¿s compl├®tion IRP.
4. **Lien Ethernet :** ne publier `Connected` quÔÇÖapr├¿s admission distante authentifi├®e ET activation r├®elle du datapath ; retirer le lien lors de la r├®vocation/Pause/arr├¬t du service, avec r├®f├®rences valides. Ne pas falsifier lÔÇÖ├®tat de connexion pour obtenir des pings.
5. **TX :** distinguer succ├¿s de copie vers une file locale de livraison QUIC distante. Pas de NBL gard├® apr├¿s compl├®tion, pas de compl├®tion double ; m├®triques honn├¬tes.
6. **RX :** v├®rifier MTU/trames VLAN support├®es, SourceHandle, `RESOURCES`, filtres OID, copie born├®e, et politique anti-MAC usurp├®e. Pas de RX inter-organisation.
7. **Installation :** aucun test de signature Microsoft, Secure Boot, HVCI ou HLK Server 2025 nÔÇÖest acquis ; la signature de test nÔÇÖest valable que dans la VM jetable.

R├®f├®rences Microsoft officielles :
- [MiniportPause](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nc-ndis-miniport_pause)
- [NdisMPauseComplete](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismpausecomplete)
- [NdisMIndicateReceiveNetBufferLists](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismindicatereceivenetbufferlists)

## 9. Marche ├á suivre pour le prochain agent : faire avancer, ne pas boucler

**Premi├¿re action, v├®rifiable : recompiler le HEAD exact de DATA_TRIAL avec EWDK.**

1. Depuis RDC-07, lire `AGENTS.md`, ce fichier, `docs/ETAT_IMPLEMENTATION.md`, `windows/driver/TRIAL-RESOLVER-LAB.md` et le dossier de preuves trial. V├®rifier `git status` dans **les deux** worktrees avant tout commit.
2. Utiliser la branche `lab/p10-realdata-trial-01` d├®j├á extraite au chemin indiqu├® en section 4, ou une copie propre. Geler un commit contenant toute modification du pilote.
3. Le script `windows/driver/invoke-ewdk-memory-lab.ps1 -GuestCredential $cred -RunId p10-realdata-head-01` sait **transf├®rer une archive Git exacte** dans la VM WDK et produire les quatre builds habituels. Il ne construit pas automatiquement le troisi├¿me `DATA_TRIAL`. Ne pas pr├®tendre le contraire.
4. Dans la **m├¬me copie fig├®e** sous `C:\LAB_ONLY\wdk-<RunId>\source\windows\driver` de la VM WDK, compiler `DATA_TRIAL` Debug et Release avec `/p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true /p:Configuration=Debug|Release /p:Platform=x64 /p:SignMode=Off`. Initialiser auparavant lÔÇÖenvironnement par `D:\BuildEnv\SetupBuildEnv.cmd amd64`, puis `D:\BuildEnv\SetupVSEnv.cmd` dans le m├¬me processus `cmd`.
5. Pour ├®viter la **boucle du batch cass├®**, la r├®f├®rence corrig├®e, r├®ellement ex├®cut├®e et avec tous ses chemins sur **une seule ligne**, est `lab/evidence/phase10-realdata-trial/wdk-9d45ebf-01/trial-build.cmd`. La recopier et remplacer explicitement **uniquement** le r├®pertoire `C:\LAB_ONLY\wdk-p10-trial-9d45ebf-01` par le nouveau `C:\LAB_ONLY\wdk-<RunId>`. V├®rifier les 10 lignes et les deux commandes MSBuild avant de lancer.
6. Les codes `trial-Debug.exitcode` et `trial-Release.exitcode` doivent ├¬tre tous deux `0`, avec z├®ro erreur/avertissement, les SYS/PDB dans `LAB_ONLY_DATA_TRIAL`, et un manifeste contenant source SHA, binaire SHA, version WDK, options et horodatage. Archiver les logs de CE run, sans copier SYS/certificats priv├®s dans Git.
7. Ex├®cuter les tests cibl├®s `trial_adapter_resolver_test.sh`, `trial_build_flags_guard_test.sh`, `ownership_tx_resolver_test.sh`, les bancs RX/Pause et le banc RX complet untracked (sÔÇÖil existe encore). Ne pas extrapoler leurs r├®sultats au noyau Windows.
8. **Puis examiner une seule course ├á la fois** : Pause pendant worker RX, CLEANUP/KVX1 pendant indication, Halt pendant SendComplete ; corriger lÔÇÖownership et d├®montrer la fin des op├®rations. ├ëviter de refaire des dizaines de bancs ├®quivalents sans ex├®cuter de nouveau contrat Windows.
9. Pr├®parer un paquet de laboratoire uniquement quand la version DATA_TRIAL finale a un build WDK exact, une strat├®gie de teardown document├®e et un rollback pr├®cis vers `PRE-PNP-KVP-CANDIDATE-801DC78`. Faire contr├┤ler les signatures, puis charger seulement dans la VM jetable explicitement autoris├®e.
10. **Premier r├®sultat r├®seau attendu :** une trame Ethernet issue ou re├ºue par la pile de Windows (compteurs NDIS + traces du service + preuve de remise), avec lÔÇÖadmission QUIC/KVP3 valable ; pas une simple copie en file, ni des octets envoy├®s depuis un client .NET simul├®. Ensuite seulement pr├®parer deux VM Windows et le serveur de recette sur Private switches distincts.

### Conditions dÔÇÖarr├¬t
- Si une commande est refus├®e par les contr├┤les dÔÇÖex├®cution, ne pas la reformuler pour contourner le refus ; documenter la limite et poursuivre uniquement le travail ind├®pendant autoris├®.
- Si la compil source du HEAD nÔÇÖest pas v├®rifi├®e, ne pas signer/charger le trial.
- Si les tests r├®v├¿lent un deadlock, une UAF ou un doublon de compl├®tion, refermer la porte ; ne pas indiquer `Connected`.
- Si un pilote provoque un crash dans la VM, arr├¬ter la campagne, r├®cup├®rer les logs/dumps et restaurer uniquement la VM cible au checkpoint identifi├®. Ne pas modifier lÔÇÖh├┤te ni un VLAN.
- Si les preuves ne suffisent pas, dire explicitement `NON TEST├ë` plut├┤t que d├®clarer une phase termin├®e.

## 10. Ce que le prochain agent doit livrer

Un seul compte rendu court : commit source, commandes r├®ellement ex├®cut├®es, r├®sultats WDK/tests Windows, preuves horodat├®es, fichiers modifi├®s, v├®rification que `main` et les VM de production sont inchang├®s, et **un seul prochain blocage technique pr├®cis**.
├ëviter les nouvelles sous-phases 10H/10I et les campagnes historiques sans raison. La phase 10 se termine uniquement par le tunnel Windows A/B r├®el.

## Point de blocage confirme apres demande de deblocage (1er novembre 2026)
- Dernier commit experimental au controle : d68211a. Code pilote identique au commit WDK 84a45f4.
- Dans la VM WDK, les fichiers trial-Debug.exitcode et trial-Release.exitcode pour wdk-p10-txstats-84a45f4-01 sont absents (lecture seule).
- Le build normal/candidat reste confirme par quatre codes 0 et InfVerif 0. Cela ne valide pas DATA_TRIAL.
- La tentative precedente de preparation du lanceur trial n a laisse aucun lanceur/artefact. La cause exacte du non-lancement ne peut pas etre determinee avec les sorties disponibles.
- Aucun contournement des controles d execution, des protections de Windows, ni nouveau canal de commande ne doit etre tente. Demander une autorisation d execution par la voie administrative normale.
- Deux blockers supplementaires independants : le lien NDIS ne passe pas Connected en production du prototype (helper sans appelant) et la recette Windows A/B requiert encore deux clients et un serveur avec segments Private distincts.
- Ne pas signer, installer ou charger DATA_TRIAL sans compilation exacte, qualification Pause/Halt et rollback cible.
- Les 3 tests RX non suivis dans main et les travaux UI concurrents ne sont pas modifies par cette branche.

## Reprise Windows agent : coherence Ethernet access
- Le pilote C impose 60..1514 octets non tagues ; le service .NET utilisait 1518. Correctif introduit MaximumAccessFrame=1514 et validation VLAN 802.1Q/802.1ad en lecture TX_PULL, ecriture RX_PUSH et pompe FrameBridge, sans modifier le format KVK1.
- dotnet build Release du service Agent : succes 0 erreur/avertissement. Trois tests cibles codec/pompe/endpoint .NET passent (option --phase10-access), mais ce sont des doublures sans trafic Windows.
- Mise a jour : l ancien echec .NET UnauthorizedAccessException venait du test de connexion au pipe SERVICE en session non interactive. Le test verifie maintenant le vrai handle serveur et ses ACL sans relachement des droits ; deux executions de la suite complete .NET ont reussi avec code 0, sans installation SCM ni pilote. Preuve : lab/evidence/phase10-realdata-trial/dotnet-pipe-acl-2026-11-01.md.
- Garde de build read-only : scripts/Test-DataTrialBuildEvidence.ps1, code 2 attendu et JSON MISSING_FOR_CURRENT_SOURCES tant que la variante DATA_TRIAL de 84a45f4 est absente.
- Preuves : lab/evidence/phase10-realdata-trial/windows-access-bridge-2026-11-01.md. Les travaux main sont exclus ; pas de fusion.

## Relecture contrats noyau et limite WDK (1er novembre)
- Microsoft Learn confirme : NDIS_IO_WORKITEM libere depuis le callback est autorise ; l indicateur NDIS_RECEIVE_FLAGS_RESOURCES permet la liberation synchrone des NBL apres indication ; NDIS_STATUS_PAUSED est effectivement utilise par le rejecteur TX. Voir lab/evidence/phase10-realdata-trial/ndis-contrats-documentes-2026-11-01.md.
- Une tentative de preparation d analyse WDK dans un nouveau dossier de la VM a ete bloquee par les controles de securite, avant compilation. Aucun rapport WDK code analysis sur cette revision ; ne pas contourner ce refus.
- Reprise prioritaire : approbation de la compilation exacte DATA_TRIAL et preparation Windows A/B sans route directe. Le statut NDIS runtime reste NON VALIDE.

## Option de recette a 2 nouvelles VM (read-only, 1er novembre)
- KVP-P10-NDIS-TEST-01 (UUID d581af1b-7270-4374-a5db-fe4f71283374) peut servir de Windows A de prerecette sur vSwitch-KVP-P10-NDIS-TEST Private deja present. Il conserve un Secure Boot Off historique, donc cela ne vaut pas qualification de securite finale.
- Plan de 2 VM au lieu de 3 : nouveau Windows B, serveur QUIC a 2 NIC Private (A existant, B nouveau), un seul nouveau vSwitch Private, aucun routage/bridge physique. Noms des VM/dossiers et switch B absents au releve.
- Chaine AVHDX de A active, quatre checkpoints existants ; aucun clonage, merge ou restore ne doit etre improvise.
- Voir lab/evidence/phase10-realdata-trial/topologie-reutilisation-a-2026-11-01.md. Rien n est cree ; demander accord explicite avant creation de VM et accord distinct avant installation de pilote.
- Le build DATA_TRIAL exact et la qualification Pause/Halt restent toujours les gates prioritaires.

## Phase 10 - laboratoire cree et prise en charge installation OS (1er novembre 2026)
- Apres accord utilisateur, cree sur KERMARIA-SRV-01 : vSwitch-KVP-P10-B Private (UUID f0e42b40-096d-4807-aa63-e3dc077f5a96), VM B UUID 6ccfd791-95fb-407e-8836-0f16d4f20d7e, VM serveur UUID c31f4734-7a60-4851-8925-a4c70175a0e1.
- Les deux VM ont Secure Boot + vTPM, disques distincts D:\VMs de 64 Gio logiques, ISO locaux montes, et seules les cartes de controle Private autorisees. Elles sont Running mais aucun OS n etait encore confirme installe au dernier inventaire.
- L utilisateur effectue la partie Windows Setup ; index Pro Windows 11 = 5, index Server Standard Experience utilisateur = 2. NE PAS recreer les VM ni modifier les checkpoint de A.
- Outils pret a executer APRES OS : scripts/Phase10-Inspect-PrivateLab.ps1 et scripts/Phase10-Configure-PrivateLab.ps1 (-Role, puis -Apply avec credentials locaux DPAPI). Tous les dry runs sont verifies ; pas de configuration IP appliquee ni cred nouvelles VM disponibles au dernier releve.
- Plan controle + identifiants : lab/evidence/phase10-realdata-trial/hyperv-os-prep-2026-11-01.md.
- Le dernier build WDK DATA_TRIAL reste NON VERIFIE ; ne pas installer, signer ou activer le datapath sur les VM en preparant les OS.

## Reprise du 1er novembre vers 19h47 : trois invites installes, reseau prive partiel
- Client A Windows 11 Pro 26200 et serveur Windows Server 2025 Standard 26100 : controle IP A 198.18.10.2/24 et serveur 198.18.10.1/24 + 198.18.20.1/24. ARP A/serveur et pings de controle verifies, sans route par defaut.
- Client B Windows 11 Pro 26200 : compte local sauvegarde DPAPI maintenant membre Administrateurs et jeton eleve TRUE. Cependant B est toujours en IP automatique 169.254.137.97, pas 198.18.20.2.
- Tentative de configuration B -Apply refusee par les controles de securite de l outil ; lecture seule apres refus montre pas de mutation. Ne pas contourner ce refus.
- Hyper-V deux switches type Private, exactement 4 ports raccordes : A + serveur A sur switch A ; B + serveur B sur switch B. Le forwarding IPv4 est desactive et le serveur ne dispose d aucune route par defaut.
- Pare-feu A et serveur A : regles ICMPv4 echo limitees aux deux IP et au seul adaptateur Ethernet ; regle serveur B limitee 198.18.20.2 -> 198.18.20.1 sur Ethernet 2.
- Checkpoints Standard B et serveur PRE-IP-KVP-P10-20261101 respectivement UUID a0c9d331-ffbf-44bc-a8c4-59a6e954ae91 et 857fa01c-42d3-4a79-80bd-de1fe42c691f ; aucune restauration.
- Scripts Phase10-Inspect-PrivateLab.ps1 et Phase10-Configure-PrivateLab.ps1 : corrections variables et deserialisation JSON, verification privil├¿ge administrateur avant mutation.
- scripts/Phase10-Test-ControlPlane.ps1 : controle global read-only prepare, mais execution refusee par controles de l outil ; pas de resultat de campagne globale.
- Preuves : lab/evidence/phase10-realdata-trial/control-plane-2026-11-01.md.
- Une fois B configure par un operateur autorise, verifier ping de controle B/serveur, aucun chemin direct A/B, puis reprendre DATA_TRIAL WDK et qualification NDIS. Aucune transmission VPN encore prouvee.

## Phase 10 - binaire serveur Windows natif retrouve et stage (1er novembre au soir)
- Binaire kvp-server-lab.exe Windows natif du commit Rust 7666a49, SHA256 51543B1C73AEBF4342AF5755C1875D8B65E0DCC608139F3D3C1860FF6DF39E9B, 8501760 octets. Binaire source rev├®rifi├® sur RDC-07 et source Rust identique a la branche lab actuelle (git diff 7666a49 HEAD -- crates Cargo.toml Cargo.lock vide).
- Copie signalee terminee via Copy-Item -ToSession dans D:\VMs\KVP-P10-SERVER\LAB_ONLY-PACKAGE\kvp-server-lab.exe sur KERMARIA-SRV-01. MAIS verification du SHA256 du staging sur hote refusee par controles de securite : contenu hote non qualifie.
- Pas de copie dans la VM Server, pas d execution, pas de certificat/politique provisionnes, pas de listener QUIC.
- La VM Windows Server 2025 ne dispose pas actuellement de cargo/rustc/dotnet dans son PATH ; le binaire natif n en a pas besoin.
- Voir lab/evidence/phase10-realdata-trial/windows-server-staging-2026-11-01.md. Ne pas executer de binaire staging sans verification de hash dans la VM.
- Le compte B est admin avec jeton eleve mais B reste sans 198.18.20.2. L utilisateur peut appliquer localement sur RDC-07 le script scripts/Phase10-Configure-PrivateLab.ps1 -Role ClientB -Apply depuis son contexte authentifie.
- DATA_TRIAL du pilote NDIS reste non compile sur les sources actuelles ; aucun tunnel Windows A/B fonctionnel ou ping NDIS.

## Controle plane LAB_ONLY A/B valide (1er novembre 2026 a 20h53)
- CLIENT-B configure par l utilisateur sur RDC-07 en 198.18.20.2/24, sans gateway ; confirme ensuite independamment via PowerShell Direct. Le compte admin et la pulsation Hyper-V sont OK.
- A 198.18.10.2/24 Ôåö serveur 198.18.10.1/24 : controles ICMP reussis. B 198.18.20.2/24 Ôåö serveur 198.18.20.1/24 : pings 3/3 dans chaque sens apres ajout d une regle ICMPv4 entrante limitee au seul segment B sur CLIENT-B.
- A Ôåö B en direct : pings echouent dans les deux sens et aucune route intersegment ni passerelle par defaut sur A et B. Hote : deux vSwitch Private, exactement quatre ports invites et aucun port ManagementOS. Serveur : Forwarding IPv4 Disabled.
- Secure Boot + vTPM actifs dans B et serveur ; VBS/HVCI non actifs (Win32_DeviceGuard VirtualizationBasedSecurityStatus 0). Il faudra qualifier cette exigence sur les pilotes. A conserve Secure Boot Off historique.
- Preuves et horodatage : lab/evidence/phase10-realdata-trial/control-plane-2026-11-01.md. Le controle plane est pret ; IL NE DEMONTRE PAS de tunnel Kermaria.
- Prochain blocage : DATA_TRIAL du dernier pilote non compile/qualifie ; verifier ensuite l integrite du serveur Rust dans l invite et provisionner TLS/QUIC. Ne pas fusionner main ni installer de pilote non qualifie.

## Reprise du soir : serveur natif Windows et controle journal (commit 18c9438)
- Source Rust serveur `1ef62603e6e41db92b0e304c116f00348c2f01cd` : `ControlStore::open` Windows a ete implemente ; fichier de journal preexistant requis, ACL parent protegees en precondition, verrou exclusif share_mode(0) et refus symlink du fichier. Anciennes fonctions Unix et tests sont conserves.
- Nouveau binaire RDC-07, NON DEPLOYE : `%TEMP%\kvp-p10-server-1ef6260\release\kvp-server-lab.exe`, 8538624 octets, SHA256 `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC`, Authenticode NotSigned.
- Tests natifs Windows serveur 7/7 et politique 4/4, Linux serveur 8/8 (Rustfmt OK), tous codes 0 sans telechargement Cargo. Banc KVP3 .NET + serveur Windows QUIC sur deux IP loopback 127.0.0.1/127.0.0.2 : code 0. Avec journal administratif actif (`KVPN_LAB_TEST_ENABLE_CONTROL=1`) : code 0 egalement, deux sessions distinctes et trames synthetiques, MAC/ACL refuses quand necessaire.
- Preuves, logs et resume : lab/evidence/phase10-native-server-build/1ef6260/README.md. Harness opt-in ajoute dans `lab/interop/tests/dual_listener_v3_server.py` au commit `18c9438` ; les secrets et certificats sont temporaires dans un dossier protege, non livres dans Git.
- Le serveur cible Windows Server 2025 KVP-P10-SERVER reste sans ce nouveau binaire : ne pas reutiliser le staging ancien b7714e5 non qualifie sur hote. Avant deployment, transfert autorise, hash SHA256 independant dans l invite, ACL journal, cle publique Ed25519, policy signee, CRL et deux sockets UDP explicitement liees 198.18.10.1 et 198.18.20.1.
- Ne pas confondre le banc loopback avec des flux QUIC effectifs dans le laboratoire a trois VM. La preuve des VM A/B exige un client reel sur chaque NIC Private et la surveillance des sockets du processus exact.
- Blocage majeur demeure : la variante pilote `KvpLabRealDataTrial=true` du code actuel n est ni compilee sur EWDK source exacte, ni installee ni qualifiee en Pause/Halt. Les ping via le miniport Kermaria ne sont PAS valides ; HVCI B/serveur est encore inactif, A historique Secure Boot Off.
- Le worktree main, ses trois fichiers de tests RX non suivis et tous les services HOME.BZH sont hors perimetre de ce commit.

## Preuve invite Windows Server 2025 : binaire Rust 1ef6260
- Hyper-V KVP-P10-SERVER UUID c31f4734-7a60-4851-8925-a4c70175a0e1. Le binaire Release natif 1ef6260 a ete transfere via RDC-07 -> KERMARIA-SRV-01 -> PowerShell Direct invite, uniquement dans un dossier LAB_ONLY.
- Nouveau fichier exact dans invite : C:\LAB_ONLY\KermariaVPN-Phase10\kvp-server-lab-1ef6260.exe ; taille 8538624 octets, SHA256 F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC. Les trois empreintes RDC/host/guest correspondent.
- Essai CLI sans arguments execute dans invite, code 1 et JSON startup_failed avec Usage attendu : executable Windows Server fonctionnel mais refus fail-closed sans configuration ; aucun listener ni service lance par ce test.
- Voir lab/evidence/phase10-native-server-build/1ef6260/guest-transfer.md. Aucun pilote DATA_TRIAL, signature, VM de production ou service HOME.BZH modifie.

## Reprise du 1er novembre 22h46 - dossier config protege, transfert refuse
- Dans KVP-P10-SERVER, `C:\LAB_ONLY\KermariaVPN-Phase10\config` est vide et sa DACL est protegee, SYSTEM et Administrateurs FullControl exclusivement. Screenshot utilisateur et lecture via PowerShell Direct concordants.
- Sur RDC-07, 13 fichiers de campagne LAB_ONLY generes par `lab/interop/tests/phase10_guest_fixture.py` sous `%TEMP%\kvp-p10-guest-fixtures-20261101`, racine ACL protegee. Le depot ne contient aucune cle privee.
- Tests independants : signature Ed25519 valide, certificat serveur coherent avec sa cle, SAN des deux IP Private, chaine des 3 certificats signee par CA labo, bindings des clients et regles ACL coherents.
- Tentative de transfert du premier certificat `ca.der` dans la VM REFUSEE par controle d execution. Aucun autre transfert ou contournement ; le dossier invite est toujours vide. Une tentative de test local avec ces memes fixtures n a pas rapporte de sortie exploitable : statut non valide.
- La campagne est ephemere, politique revision 1 validite initiale 2h, environ 3553 secondes restantes a 22h46 ; re-creer une nouvelle campagne si expiration.
- Faits, blocage et gates : lab/evidence/phase10-native-server-build/1ef6260/fixture-preflight.md.
- Ne pas declarer le serveur demarre ni le tunnel operationnel. L etape du build DATA_TRIAL exact reste bloquante, independamment des certificats.

## Reprise de fin de soiree du 1er novembre : code 91b9dbb et preuves natives
- Nouveau commit de SECURITE serveur `91b9dbb9db74c6a71c48cba9fa0ef00ee3a49241` : le journal administratif exige des entrees JSON exactement canoniques. Auparavant `.lines()` supprimait silencieusement CR ; test Windows RED code 101, puis GREEN 8/8 apres correctif. Linux 9/9 avec test de corruption CRLF/espaces.
- Build Windows natif Rust/Cargo 1.88.0, LLVM-MinGW 23.1.4 en Release, offline/locked, -D warnings : code 0. Binaire RDC-07 `%TEMP%\kvp-p10-server-91b9dbb\release\kvp-server-lab.exe`, 8538624 octets, SHA256 `1912DFC0DCD14D5223758F22FA26692953BB6FB63EB9CFA1DC9E8AA240E9764A`.
- Banc KVP3 .NET sur 127.0.0.1 et 127.0.0.2 avec journal administratif actif : code 0, sessions, trames synthetiques et refus MAC/ACL. Preuves : lab/evidence/phase10-native-server-build/91b9dbb/README.md et logs. Ce n est PAS un vrai trafic entre deux VM ni une preuve DATA_TRIAL.
- Tentative de stage du nouveau binaire vers D:\VMs\KVP-P10-SERVER\LAB_ONLY-PACKAGE sur hote : aucune sortie exploitable, verification independante file absent ; pas de relance. L executable 1ef6260 dans l invite est intact et AUCUN nouveau service Windows n a ete lance.
- Les 13 secrets/certificats ephemeres restent sur RDC-07 avec controle ACL et preuves cryptographiques precedentes. Transfert de certificat en VM refuse par controle de securite : ne pas modifier la voie pour contourner ce blocage.
- Le pilote Windows NDIS `DATA_TRIAL` ne dispose toujours pas de build WDK exact ni de tests runtime Pause/Halt ou ARP/ICMP A/B ; ne pas le charger avant validation et rollback.
- WORKTREE main et services production HOME.BZH inchanges.

## Fin de soiree 1er novembre - correctif TX chaine NBL double parcours
- Nouveau code pilote exact `269bc8636dedca8fcfe528ecfa489bcf1a1140f5` : `KvpNdisQueuePushNbl` refuse les inconsistances entre le nombre de NB prevalides et ceux du staging, et recontrole la longueur 14..1514. Aucun slot incomplet ne doit etre publie et le staging est libere en cas de rejet.
- Un nouveau banc `windows/driver/tests/adversarial_tx_chain_mutation_test.sh` simule une chaine reduite, agrandie, longueur MTU modifiee et cas nominal via le hook NDIS de test. Avant correctif, assertion sur publication de lot incomplet, code 134 (RED) ; apres correctif code 0 (GREEN).
- Le banc est integre dans `windows/driver/tests/test_models.sh` qui couvre maintenant 13 tests C, tous codes 0 avec ASan/UBSan. `adversarial_pause_staging_test.py` et `ownership_candidate_purge_test.py` code 0.
- Documentation et sorties de tests `lab/evidence/phase10-realdata-trial/tx-chain-269bc86/README.md` ; summary.json et logs. Ce sont des modeles C/Linux, NON une execution WDK/kernel.
- Les builds EWDK anciens standard/candidat de 84a45f4 sont obsoletes pour cette revision pilote. Le compile exact `KvpLabDataCandidate=true` + `KvpLabRealDataTrial=true` n a pas ete autorise/valide. Ne pas contourner les blocages execution et ne pas installer pilote non qualifie.
- Cote serveur, binaire Rust 91b9dbb a ete compile et teste sous Windows sur RDC-07. Il n a PAS ete stage ni deploye dans la VM (nouveau fichier absent sur l hote au controle). L invite KVP-P10-SERVER conserve le binaire anterieur 1ef6260. Config mTLS/policy non transferee en raison des controles execution ; aucun vrai QUIC A/B.
- Les VM LAB_ONLY, les switches Private, les services de production, le worktree main et les fichiers non suivis RX sur main sont intacts.

## Dernier build WDK standard/candidat du 1er novembre : source 713f26f
- Revision driver/archive du lanceur EWDK `713f26f2904e96b338ed7c3c75ba9d95e984db1d`, incluant le correctif TX NBL source 269bc86. Archive SHA256 8F22B3A1F5730415D17EB03396DCAC4A0FEED53A9E3FC566732061C6A2EAECD3.
- Dans KVP-WDK-BUILD-LAB, compilations standard Debug/Release et candidat Debug/Release = 4 codes 0 avec ZERO warning/erreur chacun ; InfVerif-w code 0, INF is VALID, SignMode Off, DriverInstallAttempted False.
- Hash du SYS candidat Release 7303C3C1E3D321BB47C04C302DB680281547D32C87D442B55FA733E5A8C0A58A, 50176 octets, conserve dans la VM de build. Aucun SYS de cette campagne installe ni signe.
- Le wrapper RDC-07 a atteint sa limite de 60s pendant la copie des preuves : seulement trois fichiers bruts recuperees localement et hash SHA256 compares VM/RDC. Resume et logs restant dans la VM a `C:\LAB_ONLY\wdk-p10-txchain-713f26f-01`.
- Preuves honn├¬tement PARTIELLES sur RDC-07 : `lab/evidence/phase10c-wdk/p10-txchain-713f26f-01/README.md` et `observed-summary.json` transcrit depuis guest read-only. Ne pas revendiquer une archive complete.
- IMPORTANT : le mode `KvpLabRealDataTrial=true` n a PAS ete compile sur ce commit. La compilation standard/candidat prouve seulement le build, pas la transition Link Connected ni NDIS Pause/Halt. Ne pas tenter de contourner les refus d execution du trial.
- Prochain passage : verification d un build DATA_TRIAL explicitement autorise, qualif PnP/DriverVerifier et vrai echange Ethernet Windows A/B avec checkpoint rollback. La production HOME.BZH est hors perimetre.

## Phase 10 - reprise du 2 novembre : gate WDK corrige, livraison encore bloquee
- `scripts/Test-DataTrialBuildEvidence.ps1` pointait toujours vers le build historique 84a45f4 ; il echouait a tort avant de controler les artefacts du pilote courant. Correction : source pilote 713f26f et preuve read-only `lab/evidence/phase10c-wdk/p10-txchain-713f26f-01/observed-summary.json`.
- Le gate verifie les codes de compilation standard/candidat, absence de signature/installation, statut INF, et la provenance explicite `GuestReadOnlyObserved_NotRawSummaryCopy` (seulement 3 fichiers locaux de preuves). Il ne declare pas une archive WDK complete.
- Test read-only `scripts/Test-DataTrialBuildEvidence.SelfTest.ps1` : PASS. Code de sortie du gate principal = 2 et JSON `TrialBuild=MISSING_FOR_CURRENT_SOURCES`, `MatchingTrialManifests=0`, `TrialInstallAuthorized=false`.
- Lecture direct dans KVP-WDK-BUILD-LAB : `wdk-p10-txchain-713f26f-01` contient le projet source et le SYS candidat Release normal, mais AUCUN `trial-Debug.exitcode`, `trial-Release.exitcode` ou SYS dans `LAB_ONLY_DATA_TRIAL`. Ne pas presenter le candidat normal comme DATA_TRIAL.
- Dans le client A KVP-P10-NDIS-TEST-01, carte Kermaria VPN Ethernet LAB_ONLY PnP OK mais Media Disconnected / LinkSpeed 0 bps, IP de controle Hyper-V 198.18.10.2/24. Server KVP-P10-SERVER : IP 198.18.10.1/24 et 198.18.20.1/24, aucun processus QUIC et dossier config vide.
- Code confirme : `KvpNdisIndicateLinkStateLab` a un test unitaire mais AUCUN appelant NDIS ; `KvpDataGateInitialize` laisse authorized=0, aucun chemin dans ce module ne le met a 1. Ces helpers dormants ne suffisent pas a activer un chemin Windows complet.
- Pour autoriser la recette finale, fournir un build exact DATA_TRIAL depuis le mecanisme d execution normal de la VM WDK, puis qualifier Pause/Halt et relier la liaison Connected uniquement a une session QUIC authentifiee avec data path RX/TX reel.
- Les controles d execution avaient refuse le transfert des CA et certains launchers, AUCUNE tentative de contournement dans cette reprise. La politique de test generee le 1er novembre est courte (2h) et expiree au 2 novembre : ne jamais reutiliser une politique expiree.
- Aucun pilote, service de production, VLAN/GPO, commutateur ou checkpoint n a ete modifie. Main a conserve ses trois fichiers non suivis RX.

## Proc├®dure de build exact DATA_TRIAL, 2 novembre 2026
- Proc├®dure d ex├®cution normale op├®rateur WDK pr├®par├®e : `docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md`. R├®utilise UNIQUEMENT la VM KVP-WDK-BUILD-LAB et les sources fig├®es 713f26f dont le hash d archive a ├®t├® v├®rifi├® ; aucun pilote n est sign├® ou install├® par cette proc├®dure.
- Aucune ex├®cution DATA_TRIAL n a ├®t├® accomplie dans cette reprise : `trial-Debug.exitcode`, `trial-Release.exitcode` et SYS LAB_ONLY_DATA_TRIAL toujours absents dans la VM de build au contr├┤le.
- Les confirmations des builds standard/candidat ne permettent PAS d inventer un r├®sultat DATA_TRIAL. Ne pas contourner les contr├┤les d ex├®cution ; si le m├®canisme normal refuse, obtenir une autorisation administrative tra├ºable.
- `scripts/Test-DataTrialBuildEvidence.SelfTest.ps1` passe et v├®rifie que le gate actuel renvoie code 2 et MISSING_FOR_CURRENT_SOURCES.
- Le lien Windows LAB_ONLY client A reste Disconnected ├á 0 bit/s, sans IP VPN : il manque un lien de confiance entre l admission QUIC, l activation contr├┤l├®e des interfaces et l arr├¬t synchronis├® Pause/Halt.

## Reprise 2 novembre : nouveau mod├¿le d admission et callbacks NDIS (commits bb1471a, 24a9b7e)
- Travail r├®el code : mod├¿le `windows/driver/kvp_link_admission_lab.c/.h` ├á g├®n├®ration, admission QUIC interne, bail local et pompes TX+RX. La disponibilit├® est invalid├®e sur les ├®v├®nements Pause, Halt, surprise remove, shutdown et reprise ; Restart ouvre une nouvelle g├®n├®ration vide.
- `ndis_skeleton.c` raccorde l invalidation du mod├¿le aux callbacks du miniport sous `KVP_LAB_LINK_MODEL_WIRED=1` dans toutes les configurations WDK. Aucun IOCTL ni ├®mission de `NDIS_STATUS_LINK_STATE` Connected n est branch├®, donc le lien reste volontairement Disconnected.
- Test du mod├¿le et de concurrence : `windows/driver/tests/kvp_link_admission_test.sh` et 14 bancs `test_models.sh` : codes 0 avec ASan/UBSan ; `link_guard_wiring_test.py` v├®rifie les appels et la non-activation du lien. Preuves `lab/evidence/phase10-realdata-trial/link-admission-24a9b7e/README.md`.
- Compilation WDK STANDARD et CANDIDAT source exacte `24a9b7edc05a940e98ee391de49fc18e88385564` dans KVP-WDK-BUILD-LAB : Debug/Release 4 codes 0, z├®ro warning/erreur chacun, InfVerif code 0 INF VALID, SignMode Off, DriverInstallAttempted false.
- Cette fois les **28 fichiers bruts** ont ├®t├® r├®cup├®r├®s int├®gralement sur RDC-07, chaque SHA256 compar├® avec la VM au transfert. `summary.json` SHA256 `36493C2258D1268C4F5D663413123B449D9F31E83D187D03252BE417E2545717`; `files-sha256.json` liste les noms/tailles/empreintes. Preuve `lab/evidence/phase10c-wdk/p10-linkwired-24a9b7e-01/README.md`.
- L ancien gate `Test-DataTrialBuildEvidence.ps1` pointait vers 713f26f ; il est maintenant ├®pingl├® ├á 24a9b7e et valide les 28 fichiers de preuve. R├®sultat `PASS_COMPLETE_LOCAL_EVIDENCE`, `DATA_TRIAL=MISSING_FOR_CURRENT_SOURCES`, code 2 ; selftest code 0. Le code 2 est voulu et emp├¬che de pr├®tendre pr├¬t.
- Runbook `docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md` actualis├® pour commit et archive hash 24a9b7e ; aucun run DATA_TRIAL actuel n a ├®t├® lanc├®, ni pilote sign├®/charg├®. La s├®curit├® des contr├┤les d ex├®cution doit ├¬tre respect├®e.
- ├ëtapes fonctionnelles non r├®alis├®es : faire passer dans une voie de confiance la preuve QUIC/signature/admission jusqu au noyau, s├®rialiser les indications NDIS pendant la fermeture/revocation/Pause/Halt, qualifier l ex├®cutable Windows Server 2025 avec config mTLS sous ACL, compiler DATA_TRIAL puis valider sous Driver Verifier et ARP/ping via les deux miniports isol├®s.
- Aucune nouvelle configuration production HOME.BZH, SoftEther, AD, VLAN, RDS, Veeam ou site web n a ├®t├® chang├®e ; le d├®p├┤t main et ses fichiers RX non suivis sont pr├®serv├®s.
- Correctif additionnel du gate (2 novembre) : identifier le commit de sources compil├®es par les pathspec Git .c/.h/.inc/.vcxproj/package et non par le dossier entier ; le commit de documentation 6fb9a6b ne doit pas invalider une compilation 24a9b7e. Contr├┤le : 28 SHA locaux v├®rifi├®s, gate MISSING_FOR_CURRENT_SOURCES (sortie 2 attendue), self-test PASS (sortie 0).


## Intervention orchestrateur du 2 novembre 2026 — blocages confirmés

- Branche expérimentale au départ `2a167a2`, sources WDK du pilote `24a9b7e`. Le gate local confirme 28 preuves standard/candidat, mais retourne 2 `MISSING_FOR_CURRENT_SOURCES` pour DATA_TRIAL ; son self-test retourne 0. Aucun build DATA_TRIAL n'a été lancé : la console autorisée de la VM WDK prescrite par le guide opérateur n'était pas accessible dans cette session.
- Serveur : hash du binaire local `91b9dbb` revérifié `1912DFC0DCD14D5223758F22FA26692953BB6FB63EB9CFA1DC9E8AA240E9764A`. Une lecture seule de la VM a retourné 1 sans résultat exploitable ; son état actuel et les ACL ne sont pas confirmés. Le transfert de certificat précédemment refusé n'a pas été retenté ni contourné. Aucune session QUIC inter-VM n'est prouvée.
- Rapport et commandes : `lab/evidence/phase10-realdata-trial/orchestrator-2026-11-02.md` et `orchestrator-b/rapport-2026-11-02.md`. Phase 10 toujours EN COURS ; pas de nouveau pilote installé, ni trafic Ethernet Windows A/B validé.
- Prochaine action prioritaire : prévol et builds DATA_TRIAL Debug/Release par la console autorisée de la VM WDK, puis vérification des preuves ; clarification administrative séparée du refus de transfert des certificats avant toute reprise de cette opération.


## Prévol WDK distant du 2 novembre — lecture seule

PowerShell Direct via SRV-01 a confirmé la VM WDK attendue, son switch Private et Secure Boot actif ; archive source `24a9b7e` SHA-256 `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B` et 297 fichiers archivés identiques aux copies extraites. EWDK et MSBuild présents ; codes DATA_TRIAL et répertoire de sortie toujours absents. L'accès en lecture seule ne prouve pas une autorisation d'exécuter DATA_TRIAL à distance : guide opérateur console et refus antérieur de préparation du lanceur. Aucune tentative de build ni nouveau refus. Détails et autorisation administrative nécessaire : `lab/evidence/phase10-realdata-trial/preflight-distant-2026-11-02.md`.


## Essai DATA_TRIAL distant autorisé du 2 novembre — incomplet

Autorisation explicite de l'administrateur du laboratoire pour PowerShell Direct dans KVP-WDK-BUILD-LAB ; prévol archive `24a9b7e` et 297 fichiers comparés réussi. Le batch DATA_TRIAL a donné Debug `-1`, journaux vides et erreur de fichier utilisé par un autre processus ; origine inconnue. Par erreur de notre batch, `if errorlevel 1` n'a pas détecté ce code négatif et Release a été lancé : journal compilateur réussite 0 avertissement/erreur mais code retour absent. SYS Release non signé SHA-256 `7382AD43343D7747C3B14A4B3EB487158A59B8A924D073C36EFA6F66697506D7`. Le gate retourne 2 `MISSING_FOR_CURRENT_SOURCES`. Campagne NON VALIDÉE, aucune installation ; ne pas utiliser le SYS. Preuves et erreur du lanceur : `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-01/README.md`. Diagnostiquer le verrou avant tout nouvel essai et contrôler explicitement chaque code non nul.

## Diagnostic et correctif du lanceur DATA_TRIAL — 2 novembre 2026

- L'essai `wdk-24a9b7e-remote-01` reste NON VALIDÉ : Debug `-1` avec journaux vides et sans SYS/PDB ; Release démarré par erreur malgré l'échec, SYS/PDB disponibles mais code Release absent. Aucune installation.
- Observation read-only ultérieure dans la VM WDK : aucun MSBuild/CL/cmd de construction actif ; les six fichiers du run connus peuvent être ouverts en lecture exclusive. **Cause exacte du verrou historique non identifiée**.
- Nouveau lanceur local `scripts/WDK-DataTrial-Run-LAB.cmd` : comparaison `if not "%RC%"=="0"`, arrêt sur code négatif ou positif, journaux/binlogs et SYS/PDB obligatoires, `/m:1 /nr:false`, aucune signature ou installation.
- Préparateur `scripts/Prepare-DataTrialRun-LAB.ps1` : SHA archive source `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`, 297 fichiers vérifiés dans **un nouveau dossier de construction** ; refuse d'écraser l'ancien dossier incomplet.
- Régression locale `scripts/Test-DataTrialRunner-Regression.ps1` : `-1` et `1` bloquent Release, `0` l'autorise, code test `0`. Entrée sans argument : code `60` ; chemin hors `C:\LAB_ONLY` : code `61`.
- Guide opérateur révisé : `docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md`. Preuve : `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-01/diagnostic-suite-2026-11-02.md`.
- **Aucune compilation DATA_TRIAL WDK n'a été relancée** au cours de ce diagnostic. Prochain objectif : nouvelle campagne dans la VM WDK, uniquement si l'exécution et le transfert des scripts sont autorisés, preuves complètes Debug/Release. Préserver les artefacts et journaux du premier essai.


## Nouvelle campagne DATA_TRIAL refusée avant build (2 novembre 2026)

Sur `e40e94e`, les scripts corrigés ont été vérifiés par le test de régression (code 0) puis transférés par le canal autorisé vers la seule VM WDK ; leurs SHA-256 correspondent. Le lancement du préparateur `Prepare-DataTrialRun-LAB.ps1` a été refusé par `SecurityError` : l'exécution de scripts est désactivée dans l'invité. Politique effective `Restricted`, cinq scopes de `Get-ExecutionPolicy -List` à `Undefined`. Répertoire neuf `wdk-p10-datatrial-24a9b7e-02` non créé ; aucune extraction ni compilation Debug/Release. Aucun contournement tenté. Gate code 2 `MISSING_FOR_CURRENT_SOURCES`. Preuve et prochaine autorisation nécessaire : `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-02/README.md`.

## Diagnostic politique PowerShell WDK du 2 novembre 2026

La lecture seule confirme Windows 11 Pro 26200, PowerShell 5.1 et le compte local KVPBuild administateur eleve. Les cinq scopes sont Undefined : Restricted est donc la valeur par defaut Windows client, sans GPO PowerShell MachinePolicy ou UserPolicy definie. Aucun changement de politique dans cette intervention. Proposition minimale : CurrentUser=RemoteSigned pour ce compte dans cette VM, puis retour a Undefined, uniquement avec autorisation administrative explicite. Voir lab/evidence/phase10-realdata-trial/wdk-24a9b7e-policy-diagnostic-2026-11-02.md. DATA_TRIAL reste non compile dans cette campagne.

## Campagne DATA_TRIAL apres autorisation temporaire (2 novembre 2026)

Sur le compte KVPBuild de KVP-WDK-BUILD-LAB, CurrentUser=RemoteSigned a ete applique comme autorise, puis restaure a Undefined dans finally ; effet initial Restricted re-verifie. Le preparateur a extrait et verifie 297 fichiers de l'archive source 24a9b7e. Le lanceur a obtenu setup EWDK=0, setup VS=0, puis MSBuild Debug a donne -1 avec message de fichier utilise par un autre processus et journaux Debug vides. Le lanceur corrige a bloque Release (aucune sortie Release). Le fichier verrouille n'est pas identifie. Gate code 2, aucune compilation DATA_TRIAL complete ni pilote installe. Preuves : lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-02-executed/README.md.


## DATA_TRIAL WDK source 24a9b7e compilee en Debug et Release (2 novembre 2026)

La campagne neuve p10-datatrial-24a9b7e-04 a extrait et verifie 297 fichiers de l'archive source. Lanceur corrige : journal texte natif MSBuild, sans redirection cmd > 2>&1. Setup EWDK/VS, Debug et Release codes 0, zero avertissement/erreur, SYS/PDB et binlogs presents. Hash SYS Debug 85F89AFA331C0A3548576C59BEE9F76CA68926D94910689865DEBD560A32C567 ; Release 7AA94CAB84706B2BE2083886CB32DA0238D0D13D206ABAF0FCF12F782216BD75. Les deux SYS sont NotSigned. Gate Test-DataTrialBuildEvidence.ps1 code 0 et hash invites compares aux copies RDC-07. La politique CurrentUser temporaire a ete restauree a Undefined, effet Restricted. La cause probable du -1 etait la redirection du shell ; fichier verrouille non identifie et erreur de fermeture PowerShell Direct encore observee apres build. Voir lab/evidence/phase10-realdata-trial/wdk-24a9b7e-04/README.md et docs/PHASE10-NDIS-QUALIFICATION-PLAN.md. Aucune installation ni trafic Windows DATA_TRIAL prouve.

