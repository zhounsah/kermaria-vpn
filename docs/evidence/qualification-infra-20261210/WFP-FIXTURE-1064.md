# Cycle natif des filtres WFP de fixture du MSI serveur 1.0.64

**PASS sur MSI-FRESH en HVCI actif, sans réseau.** Le banc `a2e92f39-ca7e-4212-8c24-db74665e9eb8` a démarré depuis son état HVCI attesté. La preuve utilise l’assembly de garde installé par le MSI exact 1.0.64. Le compagnon et l’enveloppe sont signés et épinglés. Authenticode et la vérification en ligne de révocation passent séparément sous LocalSystem pour les deux fichiers et l’assembly installé. L’empreinte de l’assembly API est `3B4DCF7D2B49710423CBBBC9A7A447225DBB7D354460F8B94C2FF07A5869D967`. [Démarrage](wfp1064-window-start.json) · [Dépôt privé](wfp1064-fixture-staged.json) · [Chaîne sous LocalSystem](wfp1064-trust-system.json)

| Phase observée | Effet |
| --- | --- |
| Prévol, PID `4080` | Les deux triplets de clés de fixture sont absents. |
| Création, PID `1744` | Le fournisseur initial et ses deux filtres exacts `BLOCK`, entrant et sortant, sont présents. |
| Remplacement, PID `1724` | Le nouveau processus observe la persistance du triplet initial, effectue le remplacement et relit les deux refus du successeur ainsi que l’absence du prédécesseur. |
| Retrait, PID `1032` | La suppression cible le successeur réidentifié. Les deux ensembles sont absents au contrôle final. |

La tâche native a renvoyé le code `0` à 14 h 39 min 39 s Paris, sous `S-1-5-18`, BFE en marche et HVCI actif. La preuve porte sur la persistance entre processus. Aucun paquet, tunnel ou redémarrage n’était dans ce scénario. [Reçu Windows et phases](wfp1064-fixture-native.json)

MSI-FRESH est revenu à `Off` à 14 h 40 min 10 s Paris. La relecture du disque en lecture seule confirme le même parent HVCI `e2575c2d-148c-432e-b2ca-cf94bce0c3c6`, le point de retour 1.0.54 disponible et les deux tâches supprimées. Le disque a été détaché après lecture. Le JSONL extrait a exactement le SHA-256 `38B94985F96DA52926BD75A6E9D7C6BCCD1BA637B8D71BE3AB5E03CDEA557375`. [Arrêt](wfp1064-window-off.json) · [Filiation à froid](wfp1064-cold-receipt-and-lineage.json) · [JSONL brut](wfp1064-native-receipt.jsonl)

Au prévol de reprise, DCA et DCB attendaient toujours à l’écran de mot de passe Administrateur intégré. La VM cliente Windows 11 restait arrêtée et déconnectée. Le dernier relevé invité du client indique `Restricted` et HVCI inactif. Aucune nouvelle activation ni preuve de chaîne n’a été tentée sur ce client. Le LAB présentait 4 Gio alloués avant le test et une enveloppe maximale de 12 Gio en comptant P3 et MSI-FRESH. [États Hyper-V ciblés](reprise-cibles-hyperv.json) · [Console P3](P3-AD-INFRA.md) · [Client Windows 11](CLIENT-WINDOWS11.md)
