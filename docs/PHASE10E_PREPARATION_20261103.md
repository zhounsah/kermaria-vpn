# Phase 10E — préparation indépendante, lecture seule

**Décision au 3 novembre 2026 : NO-GO pour les essais 10E.** Le rapport [10D](PHASE10D_RESULTATS.md) à `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2` conclut que l'ouverture IPC positive sous SID SCM, l'admission et le chemin Windows complet ne sont pas prouvés. Le lancement automatisé de l'autotest IPC a été refusé par le contrôle de sécurité ; il n'a pas été relancé ni contourné. Le retour arrière n'est pas démontré. Les [observations datées](../lab/evidence/phase10-realdata-trial/overnight-10e-20261103-observations.md) concernent Hyper-V et non l'état courant des invités.

## Topologie envisagée et limites

```text
Windows A : NDIS-TEST-01 ── Private NDIS-TEST ──┐
                                               SERVEUR LAB QUIC / relais KVP
Windows B : CLIENT-B ───── Private B ──────────┘
QUAL-01 ── Private QUAL (isolé du serveur observé)
```

Les deux réseaux de transport sont distincts ; le serveur est le seul participant commun observé à ces deux switches. A désigne ici une **candidate** : son identité, version pilote, service et aptitude 10D doivent être vérifiées ; la VM QUAL où le pilote et le service ont été observés historiquement n'a aucune carte sur les réseaux du serveur. Ne pas supposer leur interchangeabilité. Le serveur ne doit pas router, ponter ou NATer les deux interfaces : examiner interfaces, routes IPv4/IPv6, forwarding, ponts et pare-feu dans chaque invité et l'hôte, tous les autres adaptateurs, VPN, routes et mécanismes de connectivité. Vérifier les attaches de toutes les VM sur chaque switch et l'absence de services parasites, puis démontrer en laboratoire l'échec du chemin direct A↔B avant activation KVP et sa fermeture après arrêt KVP. Documenter les interfaces et adresses de test sans passerelle ni DNS de production ; utiliser un préfixe LAB_ONLY non chevauchant confirmé libre. Des switches distincts seuls ne prouvent pas l'absence d'un pont logiciel ou d'un chemin réseau indirect.

Le service relais doit écouter seulement sur les interfaces du labo ; identité mTLS, politique signée et ports A/B distincts sont à vérifier ; ne pas créer de bridge physique. L'IP utilisée pour joindre le serveur et l'IP sur l'adaptateur KVP doivent être distinctes et les routes documentées pour éviter que le trafic testé emprunte le transport. Ne pas simuler `Connected`.

## Conditions d'ouverture

1. Preuve native 10D sur les composants et versions effectivement utilisés : SID SCM, KVC1/KVO2, exclusivité, refus sans admission, KVB2/KBR0, bail, KPR1/KPH1, KVL0, `Connected` authentifié et véritable TX/RX. Identités de source, paquet, SYS/INF/CAT, VM et hashes reliés aux journaux. Tests synthétiques et boucle locale exclus comme preuve Windows.
2. Topologie A/B ci-dessus vérifiée dans les invités, chemin direct négatif et absence d'autres chemins, isolation de production, relais fonctionnel et horloges/corrélation établies. Tout changement Hyper-V ou invité exige autorisation distincte et plan approuvé.
3. Pour **chaque** VM affectée, sauvegarde ou checkpoint approprié à l'état cible, identité et chaîne de disques vérifiées et retour arrière **effectivement testé sur une copie isolée ou sur une VM jetable équivalente**, résultats horodatés vérifiés. Les anciens checkpoints ne sont pas des sauvegardes de l'état courant ; leur restauration peut effacer des données et configurations postérieures. Aucun ne reçoit ici d'approbation.
4. Un opérateur identifié, console hors réseau indépendante, collecte de dumps, place disque et limites de temps ; autorisation explicite du périmètre et des actions. Avant chaque action vérifier HEAD, empreintes, VMId, topologie, incident nouveau et point de retour. Si accès ou preuve absent : BLOQUÉ.

## Matrice de preuve : huit étapes, dans chaque sens

Pour une trame Windows émise par A puis par B, associer sens, horodatage UTC et incertitude d'horloge, identités VM/interface/port/session/epoch, longueur et empreinte de la trame ; capturer les bornes avant/après et les compteurs d'erreur. Choisir une trame LAB_ONLY identifiable et éviter les secrets dans les journaux. Une empreinte répétée seule ne prouve ni ordre ni unicité. Corroborer par sources indépendantes ; identifier les éventuels trous d'instrumentation avant la campagne.

| # | Étape | Preuve minimale requise pour chaque sens | État |
|---|---|---|---|
| 1 | Windows TX | Capture côté pile source et compteur NDIS du bon adaptateur, corrélés à la trame | BLOQUÉ |
| 2 | TX_PULL | Trace agent/IOCTL et compteur pilote d'extraction pour même trame et génération | BLOQUÉ |
| 3 | QUIC write | Trace agent d'écriture acceptée, session et résultat ; la mise en file ne prouve pas livraison | BLOQUÉ |
| 4 | Relais | Journaux serveur authentifiés réception, décision port/hub et transfert vers l'autre port | BLOQUÉ |
| 5 | Peer QUIC read | Trace agent destinataire avec empreinte, session et lecture complète | BLOQUÉ |
| 6 | RX_PUSH | Résultat IOCTL destinataire, compteur de refus/acceptation et même génération | BLOQUÉ |
| 7 | Indication NDIS | Trace ou compteur d'indication et fin correcte de propriété NBL sur l'adaptateur destinataire | BLOQUÉ |
| 8 | Windows RX | Capture pile destinataire et réception OS de la même trame ; ARP et ping dans les deux sens | BLOQUÉ |

Un PASS exige huit preuves cohérentes dans les deux sens, contrôle négatif sans tunnel et analyse des pertes/duplications. L'évaluateur local mentionné dans 10D conserve `NON PROUVÉ` même pour des relevés complets déclarés : il ne remplace pas une vérification indépendante. Aucun de ces événements n'a été observé par ce relevé.

## Retour arrière futur — procédure contrôlable, non exécutée

1. Avant toute intervention, figer une fiche par VM : FQDN hôte, VMId, état, cartes/switch IDs, disques et chaîne VHDX/AVHDX, identifiant exact du point de retour et date, version/hash pilote et agent, PnP, service, réseau, protections et état attendu après restauration. Exporter hors VM les preuves et données de labo à conserver, sans secrets ; vérifier intégrité et espace. Mesurer aussi l'état des autres VM. Interrompre si identification ou chaîne ambiguë.
2. Faire approuver explicitement le point et le coût de perte des modifications postérieures ; vérifier que les points de retour des VM composant le scénario sont cohérents. Si le système partagé ou une donnée de production est impliqué, arrêt et procédure distincte. Vérifier la capacité de restauration et l'accès console ; tester le retour sur une copie isolée équivalente, enregistrer preuve de restauration et état comparé. Sans preuve, aucun GO.
3. En incident, arrêter la campagne, préserver journaux et dump sans effacer l'état utile, noter heure, symptômes et VMId ; ne pas multiplier redémarrages ni désinstaller le pilote. Prévenir l'opérateur et valider la portée exacte. Si indisponibilité ou intégrité non maîtrisée, laisser en état et escalader.
4. Uniquement après autorisation spécifique, l'opérateur sur l'hôte exact résout le checkpoint par **VMId et checkpoint ID**, vérifie qu'il appartient à cette VM et correspond à la fiche, puis applique la procédure Hyper-V approuvée avec sa confirmation. Ne jamais sélectionner par nom seul : B et serveur ont des noms de checkpoint identiques. Ne pas restaurer QUAL sur le checkpoint nommé pour TEST, ni restaurer automatiquement plusieurs VM. Arrêter au premier écart ; une restauration détruit les changements postérieurs et peut affecter l'état mémoire et les sessions.
5. Après restauration, vérifier avec `Get-VM -Id <VMId>`, `Get-VMSnapshot -VMId <VMId>`, `Get-VMNetworkAdapter -VMId <VMId>` et `Get-VMHardDiskDrive -VMId <VMId>` puis comparer à la fiche ; dans l'invité, contrôler identité, intégrité et disponibilité, version/hash des fichiers attendus, service et PnP, interfaces/routes, protections et journaux. Vérifier à nouveau les autres VM et l'isolement ; archiver les sorties, codes et horodatages. Ne déclarer retour réussi que si tous les critères attendus et la disponibilité de l'invité sont démontrés ; sinon incident ouvert, pas de reprise de campagne.

## Conditions d'arrêt et statut

Crash, deadlock, double complétion, UAF suspectée, divergence d'identité/hash, fuite réseau, refus de contrôle ou anomalie inexpliquée : arrêt immédiat, conservation des preuves, pas de contournement. Pause/Restart/Halt, CLEANUP, perte QUIC, cycles service, déchargement et réinstallation sont **BLOQUÉS**, leur protocole détaillé et l'autorisation relevant d'une campagne ultérieure après les conditions ci-dessus. Aucun test destructif, changement de VM, checkpoint, pilote ou réseau n'a été effectué dans cette préparation. Aucune validation de production, HVCI ou Server 2025 n'est revendiquée.
