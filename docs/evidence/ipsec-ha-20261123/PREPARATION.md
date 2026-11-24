# Préparation IPsec et témoin du 23 novembre 2026

Le commit `36b09954` raccorde les commandes de la console à l’appliance strongSwan et la lecture des associations IKE/ESP à VICI. Les contrôles locaux ont exercé les contrats Web, .NET, Rust et Pacemaker avec des données de test. La recette du trafic et de la bascule reste prévue avec les Livebox.

## Ressources Hyper-V observées

| VM | Hôte | GUID | vCPU et plafond | RAM dynamique (min / démarrage / max) | VHDX dynamique |
| --- | --- | --- | --- | --- | --- |
| `Kermaria-IPsec-A` | `KERMARIA-SRV-01` | `0e360a63-8157-4bad-92bc-4af4a56c7aca` | 1 à 50 % | 512 / 768 / 1 024 Mio | 12 Gio |
| `Kermaria-IPsec-B` | `KERMARIA-SRV-02` | `8dac56b4-53a9-4e55-a202-472d4bdcbeb8` | 1 à 50 % | 512 / 768 / 1 024 Mio | 12 Gio |
| `Kermaria-IPsec-Witness` | `KERMARIA-SRV-03` | `c40b478e-73b8-45d8-9c16-ca614d71e5d8` | 1 à 25 % | 384 / 512 / 512 Mio | 8 Gio |

SRV‑02 avait 6 131 Mio de mémoire libre juste avant le contrôle de démarrage avec l’image finale. Les trois VM sont de génération 2. Le démarrage sécurisé est activé. Le contrôle initial a été effectué avec les cartes déconnectées, puis a relevé `Off` et 0 Mio de mémoire allouée sur les trois VM. Les paramètres et services des VM Windows SRV‑24 et SRV‑25 sont hors du périmètre d’intervention.

## Image et démarrage

- L’image Ubuntu Minimal a chargé son noyau, puis a échoué au montage de sa racine. L’événement Hyper-V 18590 a signalé `Unable to mount root fs` sur les trois VM. L’arrêt forcé a été limité aux trois nouvelles VM après lecture de cet événement et confirmation de l’absence de pulsation.
- L’image finale Ubuntu Server 24.04 LTS inclut `initramfs-tools`. La signature du manifeste Canonical a été vérifiée avec le trousseau Ubuntu Cloud. SHA‑256 de l’image QCOW2 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`. `qemu-img compare` a vérifié la correspondance du VHDX converti. Les SHA‑256 de l’archive et du VHDX ont été contrôlés sur chaque hôte avant le redimensionnement et le raccordement.
- La pulsation de l’invité et l’intégration d’arrêt ont été observées actives avant un arrêt normal sur chaque VM. La dernière inspection a confirmé un seul disque de démarrage attaché et environ 2 104 Mio de fichiers VHDX par VM. Les archives transférées et les disques préparatoires non attachés ont été supprimés après vérification, pour un total d’environ 1 743 Mio par hôte.

## VLAN 90 et quorum réel

L’administrateur a autorisé le raccordement au VLAN 90 pour l’administration et le quorum. Les deux ports Ethernet de SRV‑02 et SRV‑03 et les deux extrémités de leur liaison montante ont été relus dans UniFi. Tous autorisaient les VLAN tagués. L’accès au VLAN 90 était déjà observé sur SRV‑01. L’unique adaptateur de chaque nouvelle VM est en mode `Access` sur le VLAN 90 de `vSwitch-VM`.

| VM | IPv4 DHCP observée | Fonction active |
| --- | --- | --- |
| `Kermaria-IPsec-A` | `172.16.90.5` | Corosync et qdevice |
| `Kermaria-IPsec-B` | `172.16.90.6` | Corosync et qdevice |
| `Kermaria-IPsec-Witness` | `172.16.90.7` | Corosync qnetd lié à l’adresse de gestion, TCP 5403 |

Les trois invités ont terminé cloud-init. Leur accès SSH a été vérifié avec les clés hôtes épinglées et sans route IPv4 par défaut. Les médias d’amorçage privés ont été démontés et retirés des trois hôtes. Les baux DHCP sont des observations de cette séance. Leur stabilisation est à traiter avant la mise en service.

- Vers 22 h 32, heure de Paris, les deux nœuds ont déclaré deux membres, trois voix et un seuil de quorum de deux. Le témoin SRV‑03 a déclaré les deux clients TLS et a confirmé leurs certificats.
- À 22 h 33 min 14 s, après arrêt normal de `Kermaria-IPsec-B` sur SRV‑02, `Kermaria-IPsec-A` a déclaré un seul membre, deux voix (la sienne et celle du témoin) et `Quorate: Yes`. Le retour de B a montré que `corosync-qdevice` exigeait son activation au démarrage. Après cette activation, les deux nœuds ont de nouveau déclaré trois voix et une connexion TLS active au témoin.
- La dernière observation sur SRV‑02 a mesuré 690 Mio alloués à B, avec un plafond de 1 024 Mio, un vCPU plafonné à 50 % et 5 392 Mio de mémoire libre sur l’hôte. Les huit tests du garde passent, et le parseur du garde accepte les sorties qdevice TLS réelles des deux nœuds.
- Pacemaker, strongSwan et nftables sont installés sur les deux appliances. Les services Pacemaker et strongSwan par défaut sont désactivés et arrêtés. L’inspection locale n’a relevé aucune écoute UDP 500/4500 sur les appliances. Le réseau de service, le stockage exclusif de l’état, le fencing effectif et la nouvelle console Windows restent à provisionner avant la recette directe avec les Livebox. Le quorum testé n’établit ni une négociation IPsec ni une bascule de trafic.

[Images Ubuntu Server 24.04 LTS](https://cloud-images.ubuntu.com/releases/noble/release/)

## Prévol de l’activation IPsec

- Le commit `a4401854` borne les lectures indépendantes de quorum, de propriété et de fencing. Les 12 tests Rust du module et les 8 tests du garde HA ont réussi. `pacemaker-cli-utils` a été installé sur les deux appliances. Les utilitaires `cibadmin`, `crm_node`, `crm_mon` et `stonith_admin` sont présents.
- Le paquet passif `Kermaria-IPsec-Linux-x64-a4401854.tar.gz` a pour SHA‑256 `07ceb8f6280996e6ff16ae71fd9f05ca87024dd9a2c90926658fe61e0c5f1df2`. Un premier candidat contenait un chemin local de cache Cargo. Il a été retiré de `Releases`, et l’ELF a été recompilé avec réécriture des chemins et suppression des symboles. Le contrôle lexical des marqueurs personnels et du banc a réussi. Les deux appliances ont installé le même ELF statique à `/usr/libexec/kermaria/kvp-ipsec`, SHA‑256 `42000c11f0a318c99ffc9e6067d53b02add8404fe8e2641d80c441a336674ff4`. Une validation de document sans secret, le refus explicite de statut en l’absence de configuration, les métadonnées OCF et celles du fence agent ont été contrôlés sur les deux Ubuntu 24.04.
- Corosync et qdevice fonctionnent sur les deux appliances. L’inspection après installation n’a relevé aucune écoute UDP 500/4500. Les services OpenSSH de SRV‑01 et SRV‑02 sont installés à l’arrêt. La gestion et le moteur Kermaria, RRAS et SSTP étaient `Running` à la lecture sur SRV‑25. La lecture équivalente sur SRV‑24 a été refusée par la passerelle avec `admin_executor_rejected` HTTP 502.

La préparation passive laisse à désigner le point d’entrée WAN dédié et les interfaces de service, le volume d’état exclusif, ainsi que le chemin privilégié des deux appliances vers les seuls GUID autorisés pour le fencing. Les données métier de recette et la révision signée restent soumises à la revue et à la garde indépendante du point de contrôle.

Le MSI Windows 1.0.29 a été construit au commit `a4401854`, avec SHA‑256 `14f6d04b3908d73a07ed25f345da7eda47f7bbd77ab87b639d96738cc0b80226`. Authenticode est valide. Le contrôle de neutralité a relevé 64 références d’infrastructure dans les chaînes de signature embarquées, dont deux dans le manifeste CMS. Le candidat est conservé dans le répertoire privé de build. Sa publication et son déploiement restent bloqués sur une chaîne de signature de confiance qui satisfait la neutralité du produit.

## Préparation des disques d’état DRBD

L’administrateur a retenu WAN1 de l’UCG‑Fiber, le VLAN 100 SERVEURS pour le LAN du pilote et deux VHDX de 4 Gio pour l’état répliqué. Chaque appliance a reçu à chaud `ipsec-state-4g.vhdx`, dynamique, sur le contrôleur SCSI 0 à l’emplacement 2. Hyper-V a observé 4 Mio alloués par fichier et un état `Running` sur les deux VM après raccordement. Chaque Ubuntu a détecté un disque brut de 4 294 967 296 octets.

Le module DRBD Ubuntu 8.4.11 se charge sur les deux appliances et `drbd-utils` 9.22.0 est installé. Les disques restent bruts. La réplication, LUKS2 et le montage Pacemaker attendent le réseau de réplication retenu. Le VLAN 91 est une proposition et n’apparaît pas dans l’inventaire UniFi consulté. Il n’a fait l’objet d’aucune création ni association au cours de ce lot. La configuration WAN et les tunnels UniFi ont uniquement fait l’objet d’une préparation documentaire.

## Création du VLAN 91 et synchronisation initiale

- Dans UniFi, `KERMARIA-DRBD` (VLAN 91) a été créé en mode **Réseau VLAN uniquement**, puis confirmé après l’essai avec retour automatique. L’inventaire du site rapporte le réseau activé. La seule modification effectuée dans la console UniFi est l’ajout de ce réseau de couche 2.
- Les interfaces `replica0` ont pour adresses `172.16.91.1/30` et `172.16.91.2/30`. L’essai préalable à la confirmation a reçu 3 réponses sur 3 dans chaque sens, avec résolution ARP des deux pairs. Le VLAN 90 a conservé le quorum à trois voix.
- La ressource DRBD `kermaria-ipsec-state` réplique en protocole C sur le lien de couche 2. A a amorcé la synchronisation des deux disques bruts. Le volume LUKS2/ext4 a été initialisé sur A et son ouverture et montage en lecture seule ont été vérifiés depuis B. Le répertoire racine du volume appartient à root et son mode est `0700`.
- État final observé sur les deux appliances : `Connected`, `Secondary/Secondary`, `UpToDate/UpToDate`. Le volume a été refermé sur les deux nœuds. Les services Pacemaker et strongSwan restent à intégrer et à mettre en service. Ce contrôle de préparation du stockage ne constitue pas une recette de tunnel IPsec.

## MSI 1.0.29 pour la recette interne, 24 novembre 2026

L’administrateur a retenu provisoirement le certificat de signature déjà utilisé par le serveur 1.0.28. Le MSI serveur 1.0.29 a été recompilé depuis `e4adedb5` et déposé sous `Releases/Candidats-Recette-Interne/1.0.29`. La signature Authenticode est valide sur le poste de build, et le manifeste CMS est signé par le même certificat. Les quatre cabinets ont été extraits sans lancer le MSI. Les 1 942 fichiers du manifeste correspondent en taille et en SHA‑256, y compris la section Web site‑à‑site. SHA‑256 du MSI `86f59fa46bf799c4981c269eb12ee8c688d8b376c8594a7d85aced1f5b825191`.

Ce dépôt est réservé à la recette interne et conserve la grille de neutralité pour la publication commerciale. La construction et le contrôle du paquet n’ont lancé aucune mise à niveau des serveurs ni négociation IPsec.

## Préparation de la recette Rue de Nantes, 24 novembre 2026

Les deux VM sont démarrées. Hyper‑V a vérifié une carte `Kermaria-IPsec-Service` en mode Access VLAN 100 sur A et B. Les cartes de service sont déconnectées en attendant le paramétrage dans les invités Linux. Les cartes de gestion et de réplication sont raccordées aux VLAN 90 et 91.

UniFi référence toujours les entrées Rue de Nantes et Colombia. Les contrôles ont porté sur l’inventaire du site. La console Hyper‑V de A affiche l’invite de connexion Ubuntu. La connexion Hyper‑V directe à B depuis le poste opérateur échoue au niveau du transport WinRM. La recette NAT‑T n’a pas été lancée et le raccordement des appliances dans la console SRV‑25 reste à établir.

L’accès d’administration `kvpops` par clé SSH a été retrouvé et vérifié sur A, B et le témoin avec les clés hôtes épinglées. Le provisionnement cloud-init a verrouillé le mot de passe local. Les deux nœuds déclarent trois voix et un quorum à deux, le témoin voit les deux clients et DRBD est `Connected` et `UpToDate/UpToDate` en `Secondary/Secondary`. Pacemaker et strongSwan sont arrêtés et aucune écoute IKE n’a été relevée.

## Cible Windows et témoin de production, 24 novembre 2026

L’administrateur concentre le travail sur la version Windows avec SRV‑24 et SRV‑25 comme paire cible. Il propose de réutiliser SRV‑10 pour l’arbitrage du quorum. SRV‑10 exécute Ubuntu, Zabbix et Grafana. Le contrôle n’a trouvé ni service SMB actif ni écoute TCP 445. Hyper‑V place SRV‑10 et SRV‑24 sur SRV‑01, tandis que SRV‑25 est sur SRV‑02. Il faut un emplacement indépendant de SRV‑01 et de SRV‑02 pour couvrir la perte de l’un des deux hôtes avec ce témoin. La fonctionnalité Failover Clustering est disponible sur SRV‑25 et le service de cluster est absent. Ces relevés sont en lecture seule.

## Essai IKEv1 natif Windows avec Rue de Nantes, 24 novembre 2026

Le profil temporaire `Kermaria-SRV25` a été créé sur la Livebox pour `192.168.100.225/32` et identifié comme `n2n_3`. Il utilise IKEv1 Main, AES‑128/SHA‑1 et le groupe 14 en phase 1 et en PFS. SRV‑25 a reçu les règles IPsec natives dédiées via WinRM Kerberos. La relecture Windows confirme la phase 1 et le PFS en groupe 14.

À 14 h 25, Windows n’a observé aucune association Main Mode ou Quick Mode et a perdu les cinq échos ICMP vers le réseau distant. La Livebox a journalisé plusieurs entrées de clés différentes pour les mêmes extrémités, puis `NO_PROPOSAL_CHOSEN` pour une proposition reçue en `MODP_1536` (groupe 5). Cette trace ne permet pas d’attribuer la proposition au processus émetteur. Elle confirme le conflit de profils sur la même adresse WAN et l’arrêt en phase 1.

Les règles temporaires Windows ont été relues désactivées. Le moteur Kermaria, RRAS et SSTP étaient toujours démarrés. Après réauthentification, la liste de la Livebox a confirmé le profil temporaire Kermaria-SRV25 désactivé et le profil historique SR000-0_CDR activé.

### Nouvel essai avec un seul profil actif sur la Livebox

Le profil historique SR000-0_CDR a été suspendu sur la Livebox, puis le profil temporaire a été activé et relu seul actif. Le profil UniFi LiveboxV4Pro-RDN était non établi et est resté configuré. Les commandes visibles dans UniFi ne proposaient pas de mise en pause réversible.

À 14 h 44 min 52 s, SRV‑25 a lancé cinq échos ICMP avec les règles de recette actives. Windows n’a observé aucune association Main Mode ou Quick Mode et aucun écho n’a reçu de réponse. La Livebox a enregistré des propositions en groupe 5 et des refus `NO_PROPOSAL_CHOSEN` dès 14 h 44 min 46 s, avant l’heure de départ du test Windows. La trace ne contient pas de proposition en groupe 14 identifiée comme émise par SRV‑25.

Après l’essai, la liste de la Livebox a confirmé SR000-0_CDR activé et Kermaria-SRV25 désactivé. Une relecture WinRM distincte a confirmé les deux règles de recette Windows désactivées et les services Kermaria, RRAS et SSTP démarrés.

### Capture Windows après l’activation manuelle du profil de recette

La liste Livebox a confirmé Kermaria-SRV25 activé et SR000-0_CDR désactivé. Les règles de recette Windows étaient désactivées à la lecture initiale et ont été activées uniquement pendant les essais. À 14 h 55, la capture ciblée sur la carte de SRV‑25 n’a enregistré aucun paquet IKE. À 14 h 57, la capture de contrôle sur la pile Windows a enregistré la connexion TCP directe vers la même Livebox, avec zéro paquet IKE observé sur UDP 500 ou 4500. Aucune association Main Mode ni Quick Mode et aucune réponse aux cinq échos ICMP.

Ethernet est en catégorie domaine. Les trois profils du pare-feu sont activés dans le magasin local, mais désactivés dans la stratégie effective. La lecture directe de la GPO `HOME - C - Windows - Configuration` confirme EnableFirewall à 0 pour les trois profils. Cette stratégie explique pourquoi les règles de sécurité de connexion ne lancent pas la négociation. [Rôle des profils de pare-feu dans l’application d’IPsec](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/).

La capture de contrôle a pour SHA‑256 `c9cdc71be6c296312feeB36d26235a15079807ae2d2bb8640c730d9c29a5f8da`. Les filtres de capture et les règles de recette ont été fermés en fin de test. Le nouvel onglet de traces Livebox n’a retourné aucune entrée et l’onglet principal est resté connecté.

### Suite de la recette avec UniFi comme pare-feu

L’administrateur a confirmé le filtrage sur UniFi et le maintien des profils du pare-feu Windows désactivés. La lecture WinRM confirme IKEEXT et PolicyAgent démarrés et la règle de recette désactivée sur SRV‑25. L’aide locale de `netsh ipsec static add policy` propose DH2048, mais ses méthodes de chiffrement Main Mode documentées se limitent à DES et 3DES. Ce chemin ne qualifie pas le profil AES‑128 de la recette.

La console UniFi locale montre `Default` sur `192.168.0.0/24` et `SERVEURS` sur `192.168.100.0/24`. Le réseau Rue de Nantes observé sur la Livebox est `192.168.1.0/24`. L’ancien recouvrement avec `Default` est donc levé. Le tunnel UniFi LiveboxV4Pro-RDN est affiché non établi et Colombia établi. Les vérifications de ce lot sont en lecture seule.

L’API Windows Filtering Platform documente un fournisseur de politiques IPsec en mode tunnel distinct des commandes du pare-feu Windows. La compatibilité IKEv1/AES‑128/groupe 14 avec NAT‑T et profils de pare-feu désactivés reste à qualifier sur SRV‑25 avant de l’utiliser comme moteur de la console. [API Microsoft de politique de tunnel IPsec](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmipsectunneladd0).

### Qualification Windows Filtering Platform sur SRV‑25

Depuis WinRM Kerberos, une sonde a ouvert une session WFP dynamique sur SRV‑25, créé un tunnel IPv4 limité à SRV‑25 et au réseau de Rue de Nantes dans une transaction, puis annulé la transaction. Les deux contextes IPsec étaient absents à la relecture. Une seconde exécution a validé la transaction et installé temporairement les paramètres IKEv1, AES‑128, SHA‑1, DH14, PFS14 et NAT‑T pour le profil pilote. La Livebox avait Kermaria-SRV25 seul activé.

À 15 h 16 min 57 s, la politique WFP était appliquée. Les cinq échos n’ont reçu aucune réponse et Windows n’a déclaré aucune association Main Mode ou Quick Mode. La capture ciblée sur UDP 500/4500 n’a enregistré aucun paquet. Le journal opérationnel IKE n’a retourné aucune entrée liée au pair dans la fenêtre de l’essai. L’acceptation des paramètres par WFP ne qualifie donc ni l’émission IKE, ni NAT‑T, ni un tunnel fonctionnel.

La fermeture de la session dynamique a retiré les deux contextes, ce qui a été confirmé après réouverture. Les trois profils du pare-feu étaient toujours désactivés, la règle persistante de recette Windows était au repos et les services Kermaria, RRAS et SSTP étaient démarrés. Les exécutables temporaires ont été retirés de SRV‑25 après contrôle des empreintes. La capture locale porte le SHA‑256 `1063df93e3ece5a25330bce5fc5ac8a36739b226adb3698598103a7dc52d1d07`.

### Contrôle des couches WFP pour un trafic émis par SRV‑25

Sur SRV‑25, une sonde WinRM a comparé le tunnel WFP standard et le mode point à point dans deux transactions annulées. Le tunnel standard crée six filtres liés à ses contextes, dont des filtres de transport IPv4 entrant et sortant, deux filtres de transfert IPv4 et les filtres IKEv4 et IPsec v4. Le tunnel point à point crée les mêmes filtres de transport et de négociation, avec quatre filtres au total. Les deux contextes de chaque essai sont absents après annulation et fermeture.

La présence du filtre de transport sortant écarte l’hypothèse d’un tunnel qui ne couvrirait que le trafic transféré. Ce contrôle ne démontre pas que le flux émis par SRV‑25 déclenche effectivement une négociation IKE.

### Classification effective du flux sur SRV‑25

La lecture des conditions WFP a confirmé les sélecteurs IPv4 `192.168.100.225/32` et `192.168.1.0/24` sur les filtres de transport entrant et sortant. Le filtre IKE utilise la paire d’extrémités `192.168.100.225` et `92.131.202.67`.

À 16 h 10, avec le tunnel point à point en session dynamique, les événements natifs ont enregistré six rejets IPsec sortants du flux vers `192.168.1.1`, quatre ICMP et deux TCP. Tous portaient `0xC0000272 (STATUS_NO_MATCH)` et SPI 0. Les captures PacketMon ne contiennent aucune trame, ce qui ne permet pas à elles seules de déterminer la classification. Le journal WFP situe le rejet dans la pile IPsec.

À 16 h 16, la variante `FwpmIPsecTunnelAdd2` avec le module IKEv1 explicitement sélectionné a été validée en transaction annulée, puis exécutée en session dynamique. La politique a été acceptée, aucune association Main Mode ni Quick Mode n’a été observée et aucun paquet IKE n’a été capturé vers la Livebox. Après fermeture, les deux contextes étaient absents et les profils de pare-feu Windows restaient désactivés. Les tests sont restés sur SRV‑25.

### Vérification d’IKE en espace utilisateur depuis SRV‑25

À 16 h 32, une sonde UDP a envoyé les propositions IKEv1 Main Mode en groupes 5 et 14, sans utiliser WFP pour déclencher IKE. La capture sur la carte de SRV‑25 confirme au moins une proposition sortante en groupe 5 de `192.168.100.225` vers `92.131.202.67:500`. Les deux sockets ont expiré sans réponse IKE. La connexion TCP de contrôle vers la même Livebox a réussi. Capture SHA‑256 `0e22fe7a2348dc85ebc5bde39c34ce71423296b6f349f3412a7272538768b156`.

À 16 h 35, l’essai a été repris depuis le port source UDP 500. La lecture préalable ne relevait ni association IPsec active ni service démarré dépendant d’IKEEXT. IKEEXT a été arrêté pour ce test, avec une tâche de secours pour le redémarrer. Les propositions des groupes 5 et 14 sont restées sans réponse. IKEEXT a été relu démarré et la tâche de secours a été retirée. RRAS, SSTP et le moteur Kermaria étaient démarrés avant et après l’essai. Les profils du pare-feu restent désactivés.

La source officielle strongSwan 6.1.0, SHA‑256 `d9484eea319481bda86f992fa69cbdbdd9c0d6f8b9a4bd793a7df45c0760d963`, a été récupérée pour préparer le moteur IKEv1 natif Windows. La préparation et la compilation se font localement dans `.codex/builds/strongswan-windows-rdn-6.1.0`. Aucune installation strongSwan sur SRV‑25 à cette étape.

### Négociation directe depuis strongSwan sur SRV‑25

Le service Windows temporaire strongSwan 6.1.0 a chargé ses modules OpenSSL, socket Windows et WFP. Le contrôle de préparation a confirmé que son processus détenait UDP 500 et 4500 et que `swanctl --list-algs` annonçait AES et DH14. La console de la Livebox confirmait `Kermaria-SRV25` activé et `SR000-0_CDR` désactivé pendant la recette.

Le 24 novembre à 16 h 58, `swanctl --initiate` a lancé IKEv1 Main Mode depuis `192.168.100.225:500` vers `92.131.202.67:500`. Le journal du moteur indique un envoi initial et trois retransmissions, sans réception de réponse. À 16 h 59, un essai avec UDP 4500 aux deux extrémités et encapsulation forcée a donné un envoi initial et deux retransmissions, également sans réponse observée par le moteur. `swanctl --list-sas` est resté à `CONNECTING`, avec le SPI du répondeur à zéro et Quick Mode en attente. Aucune association ESP ni aucun trafic dans le tunnel. Les traces de ces deux essais restent à corréler côté Livebox.

La relecture WinRM après les essais a confirmé IKEEXT, RRAS et SSTP démarrés, les trois profils du pare-feu Windows désactivés et zéro association native Main Mode ou Quick Mode. Le service strongSwan temporaire, les tâches de secours et les fichiers de configuration contenant la clé de recette ont été retirés. Les binaires de recette et le journal sont conservés dans le dossier temporaire dédié sur SRV‑25 pour l’analyse.

### Capture du premier échange IKEv1

Le 24 novembre, la capture de 17 h 02 limitée aux cartes réseau contenait les échanges TCP de contrôle avec la Livebox. Aucun datagramme IKE n’y apparaissait. À 17 h 04, avec un filtre sur l’adresse du pair et la capture étendue aux composants Windows, PacketMon a décodé deux datagrammes sortants distincts vers UDP 500, chacun visible sur plusieurs composants, dont TCP/IP et le filtre Npcap de l’interface Ethernet. L’échange décodé est IKEv1 Main Mode, AES‑128, SHA‑1, MODP_2048, authentification par clé prépartagée. La durée de vie proposée sur le réseau est de 31 680 s. strongSwan ajoute par défaut 10 % aux 28 800 s configurées pour la réauthentification.

La capture ne contient aucun datagramme IKE entrant pour ce pair. Le cookie initiateur `3a4b6ab2e98df48f` et les horodatages `17:04:05.402` et `17:04:16.594` permettent la corrélation avec les traces de la Livebox. L’émission est attestée dans la pile de SRV‑25 et la réception côté Livebox reste à vérifier. SHA‑256 de la capture étendue : `bd9515a95e5f1a9f12791e2af4bdeac1ce81b07e780d99705f7f9e89031706f9`.

Après capture, PacketMon était arrêté sans filtre restant. Le service temporaire et les fichiers de configuration de l’essai étaient absents. IKEEXT, RRAS et SSTP étaient démarrés.

À 17 h 06, strongSwan a utilisé UDP 45020 comme port source et UDP 500 comme port de destination. IKEEXT est resté en service. La capture a décodé la demande IKEv1 Main Mode à `17:06:58.844`, cookie initiateur `c3a592c5fedae942`, AES‑128, SHA‑1, MODP_2048 et durée de vie annoncée de 28 800 s. Aucun datagramme IKE entrant n’a été capturé. Le moteur est resté en `CONNECTING`. La relecture a confirmé zéro association IKE ou ESP native, les services IKEEXT, RRAS et SSTP démarrés et le retrait du service et des fichiers de configuration temporaires. SHA‑256 de la capture : `5cae3b88c9bd2984ee271e6f4a7b82a3f693e9a2d25f6a1cb459bd86851e5c06`.

### Corrélation entre la Livebox et SRV‑25

L’éditeur du profil `Kermaria-SRV25` (`n2n_3`) confirme le mode Main, AES‑128/SHA‑1, DH14 en phase 1 et PFS14 en phase 2, avec des durées de 28 800 s et 3 600 s. Les traces ouvertes dans un onglet séparé couvrent l’essai de 17 h 06. Elles montrent des refus `NO_PROPOSAL_CHOSEN` pour `MODP_1536` provenant de l’adresse publique `82.66.104.49:500` toutes les cinq secondes, avant, pendant et après cet essai. Aucune entrée visible n’identifie la demande DH14 ni le cookie `c3a592c5fedae942`.

À `17:12:16.219`, PacketMon sur SRV‑25 a capturé une nouvelle demande IKEv1 Main Mode entre les ports UDP `45021` et `4500`, avec marqueur non-ESP, AES‑128/SHA‑1, DH14, durée de vie de 28 800 s et cookie `865ecd9559500574`. Aucun datagramme de retour n’est visible dans la capture. Entre `17:12:13` et `17:12:38`, la Livebox a journalisé six rejets DH5 sur UDP 500, aucun DH14 ni le cookie de l’essai, et `Tunnel 'n2n_3' NOT established`. Les traces ne permettent ni d’attribuer les paquets DH5 à un processus derrière l’adresse publique, ni de localiser le point de perte de l’échange DH14. SHA‑256 de la capture NAT‑T : `75cef0465ae746d30c5a1502df60c24dc66eb1696535290e40b8bbd9c916f778`.

Le profil Livebox a été relu sans modification. IKEEXT, RRAS et SSTP étaient démarrés après l’essai, sans association Main Mode ou Quick Mode native. PacketMon, le service strongSwan et la configuration temporaire ont été retirés ou arrêtés selon leur état de départ.

### Captures corrélées sur SRV‑25 et WAN1

Après autorisation de l’administrateur, deux captures de 30 s ont été lancées dans UniFi sur `Internet 1`, interface `eth6`, adresse `82.66.104.49`. Les fichiers conservés sont filtrés sur le pair Livebox et les ports UDP 500/4500. Aucune modification de la configuration UniFi.

- De `17:16:52.662` à `17:17:21.956`, WAN1 voit trois propositions IKEv1 DH14 émises par SRV‑25, cookie `8a062562d8c1ac9e`, source publique UDP 45020 et destination Livebox UDP 500. Aucune réponse portant ce cookie. SHA‑256 de la capture filtrée : `e8c29aedec235c455c0aa732b108b36219d0bcf349fea69688ca214ec7683a09`.
- De `17:18:32.052` à `17:19:01.605`, SRV‑25 émet depuis UDP 500, cookie `348aebaeff5dc0aa`. WAN1 voit les trois propositions DH14 avec port source traduit en UDP **117** et destination UDP 500. Aucune réponse portant ce cookie. SHA‑256 de la capture filtrée : `d5fa3d72009a81c2878b39e770d0853d33c042638f430c03cca40d635c5abe79`.
- Dans les deux fenêtres, WAN1 transporte aussi des propositions périodiques depuis le port public UDP 500, suivies de retours Livebox `NO_PROPOSAL_CHOSEN` portant leurs propres cookies. À `17:18:49.403`, la Livebox initie en DH14 depuis UDP 500 vers WAN1 UDP 500. À `17:18:49.405`, WAN1 renvoie `NO_PROPOSAL_CHOSEN` pour ce même cookie `1ff4a756b68875ab`.

UniFi affiche `LiveboxV4Pro‑RDN` non établi sur WAN1, `RDN‑SRV25‑UniFi‑Recette` désactivé, et `LiveboxV4Pro‑Colombia` établi. Le mode de gestion propose `Pause` pour le seul profil historique Rue de Nantes. Les essais établissent que les demandes de SRV‑25 sortent sur WAN1 et qu’un autre échange utilise en parallèle le port public 500. La cause exacte de l’absence de réponse aux demandes traduites n’est pas établie à ce stade. La lecture après essai a confirmé IKEEXT, RRAS et SSTP démarrés sur SRV‑25.

### Essais avec les VPN UniFi désactivés et les DNAT configurées

La console confirme les trois profils site à site UniFi en état désactivé. Les règles `RDN-SRV25-IPsec-500-Recette` et `RDN-SRV25-IPsec-4500-Recette` traduisent sur WAN1 les datagrammes de `92.131.202.67` à destination de `82.66.104.49` vers `192.168.100.225`, en conservant les ports. La capture WAN1 a vu deux initiations en UDP 500 à `18:15:54.297` et `18:16:42.981` sans livraison visible sur SRV‑25. SHA‑256 de la capture filtrée : `041982ae6aed1c27c10cf4d50f55c6d6c80bf756b98824a6e69315b8305d3845`.

Après confirmation que les deux DNAT étaient actives, le test initiateur Windows à 18 h 19 n’a reçu aucune réponse IKEv1. Lors de la relance depuis la Livebox, WAN1 a capturé trois demandes UDP 500 portant le cookie `8c14e9f9b660cf2d` (`18:21:45.767`, `18:21:55.694`, `18:22:15.784`). La capture simultanée de SRV‑25 a enregistré le trafic TCP de contrôle avec la Livebox et aucun paquet IKE de ce pair. Aucun échange IKE ou ESP n’a été établi. SHA‑256 de la capture WAN1 filtrée : `897ede4e4597b574a017803d60ad61b7453ba121c1dc1d5565e710a0c691adf4`. IKEEXT, RRAS et SSTP ont été relus démarrés après retrait du service de recette.

Le port forwarding classique a été essayé avec WAN1, protocole UDP, source limitée à `92.131.202.67` et destination `192.168.100.225`, après mise en pause vérifiée des deux DNAT. Le formulaire UniFi affiche `Port 500 is used by LiveboxV4Pro-RDN`, bloque l’ajout avec le port 500, et affiche la même réservation pour UDP 4500. Le profil UniFi cité est désactivé. Aucune redirection classique n’a été créée. Les deux DNAT de départ ont ensuite été réactivées individuellement et relues actives. Les profils VPN de la passerelle sont restés désactivés.

### Redirections classiques corrigées par l’administrateur

Vers 18 h 30, l’administrateur a retiré les profils site à site de l’UCG et corrigé les règles `UDP 500` et `UDP 4500`. La console confirme `82.66.104.49:500` vers `192.168.100.225:500` et `82.66.104.49:4500` vers `192.168.100.225:4500`, sur WAN1. Les règles classiques affichent `Any` comme source. Les règles DNAT spécifiques de recette étaient encore actives en parallèle.

À 18 h 31, la capture de SRV‑25 a vérifié l’émission de la demande IKEv1, cookie `847fb19559672fc5`, sans retour. À `18:32:28.309`, `18:32:38.345` et `18:32:58.432`, WAN1 a capturé des demandes initiées par la Livebox, cookie `ffea83465cec126f`. La capture simultanée de SRV‑25 contenait la connexion TCP de contrôle et aucun paquet IKE de ce pair. SHA‑256 de la capture filtrée WAN1 : `807f6882bbf08905ab710b9636cc361eab2011237d48af6cd7efdcca7e69720c`.

Les deux DNAT redondantes de recette ont été mises en pause et les redirections classiques relues actives. Entre `18:35:05.734` et `18:37:10.039`, WAN1 a capturé quatre demandes IKEv1 entrantes depuis la Livebox sur UDP 500. Les trois datagrammes au cookie `83c4b90d009a285f` sont dans la fenêtre de capture simultanée de SRV‑25. Sa capture contient 16 événements, dont le trafic TCP de contrôle, et zéro datagramme IKE de ce pair. SHA‑256 de la capture filtrée WAN1 : `b9eab61f59f0a337badb0187fcaff8da38c987956247ceb4d988405d66891f8c`. Le journal de flux UniFi indique par ailleurs `Allow All Traffic` pour le flux sortant IKE de SRV‑25 sur Internet 1, avec quatre paquets envoyés et zéro reçu. Les services Windows IKEEXT, RRAS et SSTP ont été relus démarrés après retrait de strongSwan et de la capture temporaire.

### Connexion IKEv1 et trafic ESP validés en recette

La console Debug a confirmé la route `br100` vers SRV‑25, l’adresse WAN1 correcte dans le sous-groupe IPv4 et les redirections `iptables` chargées avec des compteurs UDP 500 et 4500 à zéro. Une ancienne entrée Conntrack `ASSURED` entre `92.131.202.67:500` et `82.66.104.49:500` conservait `82.66.104.49:500` comme source de retour. L’entrée a été effacée avec un filtre couvrant les deux adresses, les deux ports et la source de retour historique. Conntrack a confirmé exactement une suppression. La négociation a alors reçu les réponses du pair sur UDP 500 et 4500.

L’identité distante est annoncée comme une chaîne et a été configurée explicitement avec `fqdn:92.131.202.67`, tout en conservant le contrôle de la clé prépartagée et la validation de l’identité. IKEv1 Main Mode a ensuite atteint `ESTABLISHED` avec AES‑128/SHA‑1/DH14. Quick Mode a sélectionné ESP AES‑128/SHA‑1/PFS14. Le noyau Windows a refusé le SPI entrant avec `0x80320035` (`FWP_E_INVALID_PARAMETER`). La variante de strongSwan 6.1.0 testée alloue des SPI pairs dans la même plage, au moyen de `0xc0000000 + 2 * permute(compteur, 134217487)` pour conserver l’unicité de la permutation. SHA‑256 du binaire de recette : `0a00f6af650db1bbc65318b9d0d2e2e8d4d3f73f2a7d1e74ca0719561af5bdf7`. [Discussion strongSwan sur le refus des SPI impairs par WFP](https://github.com/strongswan/strongswan/discussions/1790)

À `18:54:39`, SRV‑25 a initié IKE sur UDP 4500. `swanctl --list-sas` a confirmé IKEv1 `ESTABLISHED` et `rdn-srv25` `INSTALLED`, `TUNNEL-in-UDP`, entre `192.168.100.225/32` et `192.168.1.0/24`. À `18:56:36–18:56:43`, huit échos ICMP de `192.168.100.225` vers `192.168.1.1` ont reçu huit réponses. WAN1 a capturé pendant ce même intervalle huit paquets ESP sortants (`ca213a0a`) et huit paquets ESP entrants (`c560eede`) sur UDP 4500. SHA‑256 de la capture filtrée : `e35475611177b6cf6383ab63f3d635f86747702767e1e712155a7d87f9796d58`.

Le service strongSwan de recette reste actif jusqu’au retour automatique à IKEEXT prévu à `19:10:58` (heure de Paris). RRAS et SSTP restent démarrés pendant l’essai. La clé partagée a été chargée dans le processus et le fichier temporaire qui la contenait a été supprimé.

### Service persistant et console Kermaria sur SRV‑25

À la demande de l’administrateur, le service strongSwan a été provisionné pour le démarrage automatique sur SRV‑25. La première bascule a échoué à la libération d’UDP 500/4500, puis le tunnel a été rétabli à `19:11:54` après attribution exclusive des ports à strongSwan. IKEEXT est arrêté et désactivé sur SRV‑25. RRAS et SSTP étaient démarrés après la bascule. L’ancien retour automatique de la recette a été supprimé après vérification du trafic. Les binaires strongSwan utilisent le correctif SPI pairs et un socket VICI AF_UNIX protégé par une DACL LocalSystem/Administrateurs. L’écoute TCP temporaire de VICI est fermée. Le socket, la configuration de démarrage et les artefacts d’intégration restent dans le répertoire privé `ipsec-local`.

Le tunnel existant a été adopté dans l’organisation `Kermaria` sous le libellé « Livebox Rue de Nantes ». La signature locale d’adoption autorise uniquement le hash `b8df536449bad951371d5e77d62c0eaae006481e33dd27d39938fabc0b834adc`. La clé prépartagée est chiffrée par DPAPI sous LocalSystem dans le brouillon et l’état désiré. Les autres révisions passent par la vérification normale d’une autorisation signée. L’intégration reprend les routes existantes d’état et de commande. « Établi » suppose IKEv1 établi, un CHILD_SA ESP installé et les sélecteurs attendus observés via VICI.

La mise à jour du paquet de la console principale a été refusée par la validation du moteur Kermaria dont la politique était expirée. Le script a restauré le paquet principal et ses services. La console site‑à‑site, construite depuis `d1f1926c`, est installée à côté, sous `KermariaVpnSiteToSiteManagement`, avec démarrage automatique et authentification administrateur habituelle sur `http://127.0.0.1:9444/` depuis SRV‑25. La console principale reste joignable sur son port existant. La console site‑à‑site a servi la page Web, annoncé le mode site‑à‑site, et répondu HTTP 401 à une lecture anonyme de l’état.

À `19:29:01`, après redémarrage de la seule console site‑à‑site, le suivi des démarrages de processus a observé trois clients VICI issus de ce service. Les PID de strongSwan et de la console principale étaient identiques avant et après. Les associations IKE et ESP sont restées actives, et les quatre pings de SRV‑25 vers `192.168.1.1` ont reçu une réponse. Un redémarrage complet de Windows et un clic d’administration depuis une session Web authentifiée restent à qualifier.

À `19:30:18`, la tâche de reprise provisoire était désactivée et les deux services dédiés étaient en démarrage automatique. La console site‑à‑site écoutait uniquement sur `127.0.0.1:9444`. ESP était toujours installé et quatre nouveaux pings ont reçu quatre réponses. RRAS et SSTP étaient démarrés.

### Préparation du VLAN SERVEURS comme sélecteur local

Le commit `9eb49977` remplace la contrainte de l’hôte `/32` par un préfixe IPv4 canonique par côté sur le moteur Windows IKEv1. L’activation d’un sélecteur couvrant d’autres hôtes exige le transfert IPv4 sur l’interface locale. L’état « Établi » exige que le CHILD_SA reprenne les deux préfixes configurés. Les tests couvrent l’hôte `/32`, le réseau `/24`, les préfixes non canoniques, le chevauchement et le cas où le pair négocie seulement un hôte. À `21:33:24`, la console de SRV‑25 servait le paquet signé mis à jour. Le démon IPsec conservait son PID et l’ancien tunnel répondait à trois pings sur trois.

Le transfert IPv4 est déjà actif sur l’interface Ethernet de SRV‑25. Dans la table UniFi, la route `192.168.1.0/24` via SRV‑25 est absente à la lecture. Après accord de l’administrateur, la révision de recette `192.168.100.0/24` ↔ `192.168.1.0/24` et sa signature d’adoption ont été préparées sur SRV‑25. La bascule reste en attente de la session Livebox et du rétablissement de l’accès administrateur à la GUI locale après la mise à jour. Le profil en service utilise encore `192.168.100.225/32`.

### Bascule et trafic du VLAN 100 validés

L’administrateur a enregistré le sélecteur distant `192.168.100.0/24` sur la Livebox de Rue de Nantes. La lecture côté SRV‑25 montrait l’ancienne révision `/32` et IKE sans CHILD_SA. La révision locale signée `3d5c30e82c631ed6ce04d1705a77ec0d1660d3de23e45049eeff9d557d0ea773` a été adoptée dans la configuration, le brouillon et l’état désiré de SRV‑25 après sauvegarde des états précédents. À `21:41:02`, strongSwan déclarait IKEv1 établi et ESP en NAT‑T installé, avec les sélecteurs exacts `192.168.100.0/24` et `192.168.1.0/24`.

La table de routage de l’UCG‑Fiber confirme la route statique `192.168.1.0/24` via `192.168.100.225`, sur SERVEURS, métrique 10 et libellé « Rue de Nantes via SRV-25 ». À `21:42:44`, KERMARIA‑SRV‑15 (`192.168.100.215`), un autre hôte du VLAN 100 utilisant sa passerelle habituelle `192.168.100.254`, a obtenu cinq réponses sur cinq de `192.168.1.1`. SRV‑25 a obtenu quatre réponses sur quatre en parallèle. Ces résultats valident le passage du trafic d’un hôte du VLAN derrière SRV‑25 et le retour des réponses dans le tunnel.

### Suppression de la boucle depuis MGMT

RDC‑07 envoyait les paquets depuis `172.16.90.1` sur le VLAN MGMT. La trace de route alternait `172.16.90.254` (UCG) et `192.168.100.225` (SRV‑25) jusqu’à expiration du TTL. Le sélecteur IPsec local `192.168.100.0/24` couvre SERVEURS uniquement. La route statique de l’UCG s’appliquait aussi aux sources de MGMT et SRV‑25 retournait le trafic hors sélecteur vers l’UCG.

La règle UniFi « MGMT - Rejet Rue de Nantes hors tunnel », IPv4 Internal → Internal, rejette précisément `172.16.90.0/24` vers `192.168.1.0/24` avant « MGMT => INTERNES ». Le test depuis RDC‑07 reçoit désormais immédiatement la réponse de rejet de l’UCG et la trace s’arrête à la passerelle. À `22:32:19`, SRV‑15 a reçu quatre réponses sur quatre de la Livebox via le tunnel. [Action Reject dans le pare-feu UniFi](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)

### Accès de MGMT via le SNAT UniFi

Après autorisation, la règle « MGMT - SNAT Rue de Nantes » traduit les connexions de `172.16.90.0/24` vers `192.168.1.0/24` en sortie de l’interface SERVEURS avec son adresse `192.168.100.254`. Le refus ciblé a été remplacé par « MGMT - Autoriser Rue de Nantes via SNAT », règle IPv4 Internal → Internal sur les mêmes préfixes. La route statique vers SRV‑25 et la révision IPsec existante sont conservées.

Le test depuis RDC‑07, source forcée `172.16.90.1`, a reçu cinq réponses ICMP de `192.168.1.1` sur cinq, de 14 à 17 ms. Le contrôle simultané depuis SRV‑15 (`192.168.100.215`) a reçu quatre réponses sur quatre. Le PID strongSwan était identique avant et après. IKEv1 et ESP sont restés établis avec `192.168.100.0/24` et `192.168.1.0/24`.
