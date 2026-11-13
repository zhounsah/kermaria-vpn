# Phase 10D — décision d'orchestration et campagne native préparée, 4 novembre 2026

> **Mise à jour après exécution :** ce document conserve la décision de préparation au moment où elle a été écrite. L'autorisation ultérieure du laboratoire et les essais natifs sont consignés dans le [rapport de reprise native](PHASE10D_10E_RAPPORT_REPRISE_NATIVE_20261104.md). La topologie effectivement utilisée réemploie les switches Private existants avec une carte QUAL ajoutée ; elle a prouvé QUAL DATA_TRIAL ↔ QUIC ↔ pair logiciel A, sans deuxième DATA_TRIAL ni ouverture 10E. Les `NO-GO` de préparation ci-dessous ne décrivent plus à eux seuls l'état actuel.

**LAB_ONLY. G1–G3 NO-GO en exécution ; 10E fermé.** Ce document intègre les trois lots indépendants issus de `38cc22e` sur `lab/p10-realdata-trial-01`. Il prépare l'essai ; il ne constitue ni un ordre de modifier SRV-01, ni une preuve de transport.

## Sources et résultats contrôlés

| Lot | Commit intégré | Constat et limite |
| --- | --- | --- |
| Hyper-V et retour arrière | `ef3ae38` | [Topologie et relevé hôte](PHASE10D_TOPOLOGIE_ROLLBACK_REPRISE_20261104.md) ; quatre VM jetables et deux switches Private **proposés**, aucun créé. Les disques actifs existants sont des chaînes AVHDX et les anciens checkpoints ne sont pas des restaurations testées. |
| Paquet DATA_TRIAL | `94cc80b` | [Rapport paquet](PHASE10D_PACKAGE_DATA_TRIAL_REPRISE_20261104.md) ; INF et CAT générés pour le SYS Release `70b1710`, InfVerif/Inf2Cat code 0. CAT et SYS non signés ; SignTool `/kp` code 1. Aucun chargement nouveau. |
| Serveur QUIC et PKI | `affc717` | [Rapport QUIC/PKI](PHASE10D_QUIC_PKI_REPRISE_20261104.md) ; builds locaux serveur, hôte CRL et agent code 0 et empreintes conservées. Aucun listener, certificat neuf, handshake ou transfert natif sur les VM cibles. |

Le [rapport nocturne](PHASE10D_10E_RAPPORT_NUIT_20261104.md) donne le seul positif natif 10D connu : sonde IPC du service sous SCM sur QUAL, événement Application 249, `kernel_ipc_probe: PASS`, limité à KVC1/KVI2/KVO2/KVB1 et aux refus de données sans admission. Il ne couvre ni KVB2, ni mTLS, ni QUIC, ni `Connected`, ni NDIS TX/RX. L'échange QUIC inter-VM historique avec clients synthétiques, 118/117 trames, ne démontre pas le datapath Windows.

L'inventaire read-only Hyper-V du lot topologie à 06:12:38 UTC confirme que les quatre anciennes VM A/B/QUAL/serveur sont Running, avec trois switches Private historiques. Une [lecture bornée via le connecteur HOME.BZH](../lab/evidence/phase10-realdata-trial/reprise-orchestrateur-20261104/readonly-home-plugin.md) à 06:24:02 UTC retrouve ces quatre VM ; elle ne donne pas d'état réseau invité. La recherche de médias de premier niveau dans les racines ISO/Images/VMTemplates de D:/E:/F: (code natif 0, liste vide) n'a identifié aucun candidat à ces emplacements ; elle ne prouve pas qu'aucune image n'existe ailleurs. D: avait environ 383,2 Gio libres, inférieur au budget conservateur de 400 Gio ; E: et F: sont plus libres, sans autorisation d'usage établie. Image Windows propre, licences, volume dédié et méthode de restauration sur copie restent à établir. Aucune capacité n'est réservée.

## Arbitrage de topologie

Les nouveaux clients C1 et C2 et le nouveau relais utiliseraient deux **nouveaux** switches Private R1/R2. C1 ↔ R1 ↔ relais ↔ R2 ↔ C2 ; aucune attache hôte, production, NAT, VLAN ou route directe. Les adresses de transport retenues pour la revue sont C1 `198.18.10.2/24`, relais R1 `198.18.10.1/24`, C2 `198.18.20.2/24`, relais R2 `198.18.20.1/24`. Elles correspondent aux deux CDP et aux SAN actuellement produits par le générateur PKI, ainsi qu'aux écoutes CRL attendues. La réutilisation des préfixes historiques est acceptable **seulement si les domaines L2 restent distincts**, propriété à vérifier avec VMId, switch ID, membres, tables de routes et contrôles négatifs ; aucun ancien switch ne doit être joint. La VM R de restauration demeure sans carte.

Ce choix résout l'écart d'adresses entre les lots A et C sans modifier les outils de confiance ni leurs bornes d'écoute. Les noms et adresses demeurent une proposition : vérifier absence de collision et état courant avant création. Ne pas l'utiliser pour contourner un refus de provisionnement ou de signature.

## Ordre de la campagne et critères de passage

1. **Décision G1.** Obtenir validation explicite du périmètre Hyper-V sur SRV-01, du volume ayant la marge requise, des images Windows Gen 2 propres et des licences, des noms de VM/switches, de la fenêtre et du geste d'arrêt. Préserver les VM existantes et leurs chaînes. Inventorier état initial, IDs et chemins ; hacher les images de référence. Aucun switch, checkpoint, interface ou pilote n'est modifié avant cette décision.
2. **Retour arrière sur copie.** Créer R, hors réseau, depuis l'image approuvée ; vérifier boot, protections et stockage indépendant. Créer un point identifié par VMId et ID, modifier des fichiers témoins jetables, restaurer ce point, puis vérifier hash initial, disparition du second témoin, boot, services et journaux. Conserver les preuves hors VM. Une réussite de R vaut pour R seulement ; vérifier la méthode sur copies équivalentes de C1/C2/relais avant toute opération destructive. En cas d'échec, arrêter G1.
3. **Isolement et contrôle.** Après autorisation, créer R1/R2 et C1/C2/relais, relever VMId, switch ID, MAC, cartes et disques ; comparer au plan. Vérifier Secure Boot/HVCI, routes IPv4/IPv6, absence de passerelle, NAT, forwarding, pont et DNS de production. Prouver que chaque client atteint uniquement son endpoint de relais et qu'aucun chemin IP direct C1↔C2 n'existe. Un ping et un simple envoi UDP ne valent pas preuve QUIC.
4. **G2 paquet.** Maintenir les protections Windows. Obtenir par la filière autorisée la signature noyau du CAT exact et vérifier sur **chaque cible** chaîne, signature, hashes INF/SYS, version Windows, Secure Boot et HVCI. Relever les nouvelles empreintes du CAT signé. Installer/charger uniquement sur les clones autorisés dont le retour est vérifié ; relever PnP, LUID, MAC, état NDIS et journaux. Le refus antérieur du contrôle de sécurité sur la signature reste fermé : aucune autre voie de signature n'a été lancée ici.
5. **G3 transport.** Publier l'agent, serveur et hôte CRL depuis les artefacts hachés ; établir ACL et accès aux clés par les identités effectives. Générer une PKI et une politique neuves après obtention des MAC PnP, vérifier dates et CDP. Prouver deux listeners QUIC et deux listeners CRL liés aux adresses exactes ; vérifier mTLS/TLS 1.3, admission KVP3 et refus fermés. Corréler KVB2/KBR0 → KVA1/KVR0 → KVE1/KVE0 → deux KPR1/KPH1 → KVL1/KVL0 → `Connected`, puis session, génération, epoch et hash sur TX_PULL, écriture QUIC, relais, lecture pair et RX_PUSH. `delivery_queued_local` seul ne suffit pas. Préserver codes natifs et journaux de chaque côté.
6. **G4/G5 fermés.** 10E Ethernet n'ouvre qu'après G1–G3 PASS et preuve de transport réel. Exiger ensuite `windows_tx → tx_pull → quic_write → relay → peer_quic_read → rx_push → ndis_indication → windows_rx` dans les deux sens. Les essais de stabilité, déchargement et réinstallation exigent en plus G4 PASS et un retour arrière vérifié sur copies équivalentes ; aucun redémarrage, retrait de SYS ou restauration implicite.

| Objectif | Verdict actuel | Preuve manquante pour GO |
| --- | --- | --- |
| 10D IPC noyau ↔ service | **GO limité à la sonde IPC historique sous SCM** | Liaison KVB2, bail, pompes et transitions NDIS sous les nouveaux binaires/VM. |
| 10D QUIC et données | **NO-GO** | Deux pilotes signés/chargés, mTLS et admission réels, `Connected` et transfert TX/RX corrélé. |
| 10E Ethernet bidirectionnel | **NO-GO** | Réception Windows sur miniport dans les deux sens et huit étapes corrélées. |
| 10E stabilité et retour arrière | **NO-GO** | G4 PASS, restauration sur copie vérifiée, puis cycles natifs observés. |

## Décision restant à prendre

L'exécution de G1 exige l'approbation explicite demandée par le fichier local `C:\Users\zhounsah\AppData\Local\KermariaVPN\PHASE10D_10E_REPRISE_APRES_NUIT_20261104.md` et par `AGENTS.md` pour les changements Hyper-V sur HOME.BZH. Il manque une image propre autorisée et un volume approuvé respectant la marge. Avant décision, seules les lectures, la préparation locale, les corrections de documentation et les contrôles statiques sont engagés. Aucun résultat GO de réseau ou de rollback n'est revendiqué.
