# Revue des correctifs SSL — 2 décembre 2026

Revue indépendante du diff `dad24c3c^..a23b5bcf`, avant recette native. Les points ci-dessous sont des constats statiques à confirmer et corriger ; aucun ne constitue une preuve native. Les commits examinés ne doivent pas être considérés qualifiés en l'état.

| ID | Priorité | Point à vérifier et corriger | Périmètre |
|---|---|---|---|
| R01 | P1 | Échec de surveillance sécurité pendant le prévol DHCP avant montée média et `ready(true)` | Activation TAP |
| R02 | P1 | Journal de libération incertaine ignoré par un profil non-DHCP sur le même TAP | Isolation TAP |
| R03 | P1 | Tentative Password en cours après changement du profil machine imposé | Reconnexion |
| R04 | P1 | Passerelle DHCP légitime rejetée, avec attribution des routes à démontrer | DHCP |
| R05 | P1 | Heure du bail comparée à une heure relevée avant capture asynchrone | DHCP |
| R06 | P2 | Photographie Windows transitoire pendant acquisition jugée divergente | DHCP |
| R07 | P2 | Renouvellement légitime après première observation non suivi | DHCP |
| R08 | P2 | Annulation avant tentative de montée média laisse un journal bloquant | TAP |
| R09 | P2 | IPv6 SLAAC acquise sur LAN L2 refusée au lieu d'être préservée | DHCP / L2 |
| R10 | P2 | Perte physique rétablie pendant nettoyage non retenue pour reconnexion | Reconnexion |
| R11 | P2 | Perte non détectée pour binding physique explicite | Reconnexion |
| R12 | P2 | Perte physique Password L3 ne produit pas le signal reconnu | Reconnexion L3 |
| R13 | P2 | Répertoire de journal absent sur client vierge en connexion directe | Installation vierge |
| R14 | P2 | Ancienne recette attend un code de refus remplacé par une catégorie générique | Recette P0 |
| R15 | P1 | Des organisations inexistantes peuvent consommer le budget global avant contrôle de portée | Courtier d'authentification |
| R16 | P1 | Le moniteur ne relit plus la configuration après attribution du bail ; une divergence apparaît sans être détectée pendant la session | DHCP / TAP |
| R17 | P1 | Une capture Windows abandonnée après annulation peut masquer une divergence tardive avant nettoyage | DHCP / TAP |
| R18 | P2 | Une panne des trames pouvait attendre la libération du verrou DHCP avant d'être traitée | Readiness TAP |

Les correctifs de R01, R02, R03, R05, R06, R08, R10, R11, R12, R13 et R14 ont été développés et passent les fixtures ciblées au relevé de cette revue. Leur comportement natif reste à prouver ; pour R10, une coupure plus courte que l'intervalle de surveillance n'est pas démontrée détectable. La recette R14 considère un motif ambigu comme inconclusif plutôt que comme preuve de révocation.

R15 et R16 ont été corrigés sur fixtures : vérification de portée avant consommation du budget et surveillance continue après attribution. Pour les profils DHCP, l'état prêt attend aussi une attribution journalisée ; cela ne fabrique pas une preuve de trafic. Le nouveau moteur transmet le hub au broker AD ; les anciens moteurs et brokers conservent le format historique, donc la validation du hub AD exige leur mise à niveau coordonnée. Pour R17, les lectures commencées sont suivies après annulation ; le nettoyage attend leur traitement pendant une seconde au maximum, puis conserve le journal si le résultat reste incertain. Pour R18, l'attente du verrou surveille aussi les tâches de trames, de contrôle et DHCP ; les tests couvrent les courses de libération du verrou. Ces tests passent sur doubles ; aucune interruption native n'est encore qualifiée.

La lecture de configuration du broker précède son quota et peut relire un historique borné à 16 Mio ; cet ordre existait déjà avant le correctif de budget et son coût sous charge n'a pas été mesuré. Aucune mise en cache d'autorisation ou limite supplémentaire n'a été introduite sans preuve des garanties de fraîcheur et de disponibilité.

R04, R07 et R09 restent ouverts : une passerelle acquise par DHCP, le renouvellement du bail et l'IPv6 globale ne sont pas encore attribués ou préservés de manière suffisamment prouvée. Le moniteur refuse une divergence détectée et conserve le journal, mais ne prouve pas sa propriété. WMI n'offre pas ici une comparaison-libération atomique ; une modification concurrente après la dernière lecture demeure une limite. Les tests de doubles n'établissent ni le comportement Windows ni la circulation réelle ; les critères natifs restent dans [MATRICE.md](MATRICE.md). Toute impossibilité d'attribuer de façon sûre une configuration doit rester un refus explicite, sans suppression supposée.
