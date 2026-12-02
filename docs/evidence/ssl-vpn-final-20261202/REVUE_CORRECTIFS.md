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

La revue et les correctifs se font par périmètres séparés. Les tests de doubles n'établissent ni le comportement Windows ni la circulation réelle ; les critères natifs restent dans [MATRICE.md](MATRICE.md). Toute impossibilité d'attribuer de façon sûre une configuration doit rester un refus explicite, sans suppression supposée.
