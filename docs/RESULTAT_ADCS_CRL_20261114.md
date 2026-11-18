# HOME.BZH — changement AD CS CRL exécuté et vérifié
**Date : 14 novembre 2026 — 09 h 14 CET (Europe/Paris).**
**Autorité :** KERMARIA-SRV-22.home.bzh / home-KERMARIA-SRV-03-CA.
**Autorisation :** confirmation explicite utilisateur, 14 novembre 2026.
**Statut : SUCCESS — publication CA, LDAP et laboratoire vérifiées.**

## Avant / après
| Paramètre | Avant | Après |
| --- | --- | --- |
| CA\\CRLPeriod / Units | Weeks / 1 | Months / 3 |
| CA\\CRLDeltaPeriod / Units | Days / 1 | Months / 1 |
| CRL de base NextUpdate | 19/11/2026 22:23 | 14/02/2027 21:19 CET |
| CRL delta NextUpdate | 14/11/2026 22:23 | 14/12/2026 21:19 CET |
| Prochaine publication base | 19/11/2026 10:13 | 14/02/2027 09:09 CET |
| Prochaine publication delta | 14/11/2026 10:13 | 14/12/2026 09:09 CET |

## Preuves
- Sauvegarde préalable configuration et deux CRL, empreintes vérifiées : `C:\ProgramData\ADCS-CRL-Change-20261114\before-settings.json`, sur SRV-22.
- Première application : échec `RPC_S_SERVER_UNAVAILABLE` juste après redémarrage ; retour des réglages initiaux confirmé, puis `CertSvc Running` et `certutil -ping` OK. L'événement DCOM 39 au démarrage a été suivi d'un événement 26 de démarrage opérationnel.
- Seconde application : attente explicite du démarrage RPC avant publication. Quatre paramètres acceptés, `certutil -CRL` = code 0, service `CertSvc Running`, ping RPC OK.
- Preuve complète SRV-22 : `C:\ProgramData\ADCS-CRL-Change-20261114\change-final.json`.
- SHA-256 CRL base : `17B414ED5A5562DADEB72848191C31D1006FE199C85578DD95124C3B03EE7BED`.
- SHA-256 CRL delta : `1A3AB943562187D77C1F038951C23CB4014CFA80E36F0525EF964FF53D0F0D14`.
- Contrôleurs de domaine SRV-17/18/19 : objets LDAP CDP vérifiés avec empreintes identiques pour les deux CRL.
- SRV-01 : tâche `KVP-LAB-SignedCRL-Sync-20261111` déclenchée et réussite, synchronisation de deux CRL vers les VM du LAB, LastTaskResult=0.
- Client Speed8 et contrôleur LAB : fichiers CRL présents avec les bonnes empreintes ; tâche `KVP-LAB-SignedCRL-Validate-20261111` déclenchée et réussie à 09h13-09h14, état `ok`, `chainOnline=true`, code 0 ; services de copie invités laissés désactivés.
- Au 14/11 09h14 : service `CertSvc Running`, `certutil -ping` = OK ; publication suivante enregistrée sur SRV-22.

## Limites / exploitation
La nouvelle durée s'applique à l'ensemble de l'autorité AD CS, pas seulement au laboratoire. La validation de deux machines LAB et des réplicas LDAP ne prouve pas la lecture sur tous les clients et toutes les zones réseau. La durée de la CRL n'est pas celle des certificats : les certificats temporaires LAB émis le 11/11 arrivent toujours à expiration le 18/11/2026. Aucune prolongation des certificats ou modification de SRV-24/25/SoftEther.
Une CRL de longue durée implique une fraîcheur de révocation potentiellement moins bonne ; maintenir la surveillance de la publication, de la réplication LDAP et du comportement de révocation client.
