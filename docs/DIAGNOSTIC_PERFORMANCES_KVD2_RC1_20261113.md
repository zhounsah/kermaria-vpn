# Diagnostic des performances KVD2 — RC1

Date : 13 novembre 2026. Branche : `codex/rc1-kvd2-performance-20261113`.
Base : `b683a8b98959d7d9c1ae37f721ad8cf9c2d1b81b`.

## Verdict

- **PASS — reproduction native :** le pilote 0.8.1.2 passe les trois cycles PnP documentés. Les deux mesures TCP descendantes de 60 s restent proches : **62,18 et 60,35 Mbit/s**. Les transferts de 15 s après chaque cycle montrent aussi environ **56,8 à 62,1 Mbit/s** de B vers A. Le niveau bas n’apparaît donc pas seulement après le dernier retrait PnP.
- **PARTIAL — diagnostic :** les options de durée, direction, flux et version iperf concordent. Les preuves révèlent toutefois une différence de réglage de socket et ne contiennent pas assez de télémétrie courante pour attribuer l’écart à un composant précis.
- **FAIL — objectif de débit :** aucune mesure 0.8.1.2 n’atteint la médiane historique 0.8.1.1 de **95,60 Mbit/s**. L’écart des deux essais RC1 est de **35,0 à 36,9 %**. Aucun correctif de performance n’est appliqué, faute de cause mesurée.

## Conditions comparées

La référence 0.8.1.1 est l’essai 44 archivé dans [`trial44-r03.json`](../lab/evidence/l2-performance-20261112/native-optimized/trial44-r03.json), SHA-256 `F32178CD78714C916D5F43F8AA32657A0D9D6E77DD28E354D4DF109CF4502D50`. Le résultat RC1 est dans [`native-rc1-r08-evidence.zip`](../lab/evidence/rc1-pnp-multicycle-20261113/native-rc1-r08-evidence.zip), SHA-256 `1BF7497011FCB99E0201090CFBB56EEAED5B053E9BDAD1826C4A25151C5FD8F1`.

| Paramètre | 0.8.1.1, essai 44 | 0.8.1.2, mesures RC1 | Observation |
| --- | --- | --- | --- |
| iperf / TCP | 3.22, descendant `-R`, 1 flux, 60 s, blocs de 128 KiB | mêmes valeurs dans le JSON | Concordant |
| Buffers effectifs rapportés | émission/réception : 65 536 octets | émission/réception : 65 536 octets | Valeurs initiales égales |
| `sock_bufsize` JSON | `0` | `65536` | Différence enregistrée; le rapport historique indique pourtant une fenêtre demandée de 65 536 octets. À réconcilier avec la commande d’origine. `iperf3 -w` règle les buffers socket des deux côtés ([documentation iperf3 3.22](https://software.es.net/iperf/invoking.html)). |
| Port du pair | 5201 | 5202 | Processus serveur distinct; comportement serveur non comparé |
| État de session | session continue durant les essais historiques | nouvelle session après trois cycles PnP | Contexte différent |
| Driver Verifier | A, masque `0x001209bb` | A, actif; même masque dans le rapport RC1 | Concordant |
| CPU du service pendant 60 s | 82,18 % d’un cœur, mesure alignée sur l’essai | aucune mesure service alignée sur les deux tests de 60 s | Comparaison CPU impossible |

Le rapport historique [`QUALIFICATION_L2_PERFORMANCES_20261113.md`](QUALIFICATION_L2_PERFORMANCES_20261113.md) affirme que la fenêtre demandée était 65 536 octets, mais le JSON brut de l’essai 44 enregistre `sock_bufsize: 0`. Les buffers effectifs affichés sont bien de 65 536 octets dans les deux campagnes. Cette contradiction empêche d’affirmer que `-w` explique à lui seul l’écart; elle empêche aussi de déclarer les paramètres strictement identiques.

Le JSON RC1 n’enregistre pas le CPU du service par fenêtre. Il donne seulement 2 937,77 s CPU avant et 3 063,33 s après la recette entière, sur 207,59 s écoulées comprenant les cycles, les reprises et les transferts. Ce ratio global n’est pas comparable aux 82,18 % d’un cœur mesurés précisément pendant l’essai historique. Les pourcentages CPU dans le JSON iperf décrivent iperf et son pair, pas le service Kermaria.

## Analyse du code TX/RX

Comparaison des sources de l’agent `c6769baf` → `c84f2e1d` et du pilote `c6769baf` → `e410ef91` :

- Les files TX, le pool RX, l’indication groupée NDIS et les pompes de trames de `SessionOrchestratorLab.cs` ne changent pas entre ces sources. Le lot par défaut reste 32; `KVPN_L2_BATCH_FRAMES` peut le remplacer, mais la recette RC1 n’en archive pas la valeur effective.
- Le changement KVD2 de traitement le plus proche du chemin de données est `a95a0c59` : il enlève une acquisition redondante de propriétaire pour TX/RX tout en conservant les validations typées. Il réduit du travail dans le chemin et ne constitue pas une régression identifiée.
- `e410ef91` ajoute la preuve terminale de drainage Halt et authentifie le reçu KVX1. Ces changements portent sur révocation et arrêt, pas sur chaque trame.
- `c84f2e1d` ajoute au contrôleur une vérification PnP par défaut chaque seconde pendant une session L2 active. Chaque vérification appelle `PilotMiniports.Discover()`, qui réénumère les interfaces, parcourt le registre des cartes réseau et interroge Configuration Manager. C’est une charge périodique nouvelle sur A, candidat plausible à mesurer pour le sens B→A, mais les preuves ne contiennent ni durée d’exécution ni CPU par fenêtre permettant de lui attribuer 35–37 %.

La différence directionnelle concorde avec cette piste sans la démontrer : les transferts A→B après PnP atteignent environ 103–109 Mbit/s, alors que B→A reste à 56,8–62,1 Mbit/s. Le débit bas se trouve donc sur le côté réception A ou sur l’émission B. Les sources de traitement RX NDIS sont inchangées, tandis que le nouveau contrôle PnP s’exécute sur A.

## Suite nécessaire pour conclure

Avant de modifier le pilote ou l’agent, il faut une comparaison avec les réglages réellement alignés : résoudre l’écart `sock_bufsize` de la preuve historique, utiliser le même port/processus pair ou documenter sa configuration, et enregistrer pour chaque fenêtre de 60 s le CPU du service et du PID système, les compteurs KVD2 TX/RX, le lot effectif, les retransmissions TCP et l’état de la politique serveur. Un essai sans `-w` sur le pilote courant isolerait d’abord l’écart de buffer; une comparaison A/B/A des pilotes ne se justifie que si cet écart ne suffit pas.

Aucun nouveau benchmark, build WDK, test logiciel ou changement VM n’a été effectué dans ce diagnostic. Aucun code de sécurité KVD2/KVR1/KVX1, ACL ou PnP n’a été modifié.
