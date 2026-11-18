> MISE A JOUR 14/11/2026 09h14 CET — CHANGEMENT APPROUVE ET REALISE : base 3 mois, delta 1 mois. Voir docs/RESULTAT_ADCS_CRL_20261114.md pour les preuves. Le reste de ce document constitue le plan historique avant execution.

# HOME.BZH — Proposition de changement CRL AD CS (14/11/2026)
## Portée
CA : KERMARIA-SRV-22.home.bzh / home-KERMARIA-SRV-03-CA.
Demande : CRL de base 3 mois, delta 1 mois. Ce sont des intervalles de publication/validité pour TOUTE la CA, pas seulement Kermaria VPN.
ETAT : PREPARE — NON AUTORISE A EXECUTER SANS VALIDATION EXPRESSE, EN RAISON DE L'IMPACT GLOBAL.

## Précontrôles réellement vérifiés
CertSvc Running, Automatic.
CRLPeriod=Weeks, CRLPeriodUnits=1 ; CRLDeltaPeriod=Days, CRLDeltaPeriodUnits=1.
Base publiée : NextUpdate 19/11/2026 22:23 CET ; delta : NextUpdate 14/11/2026 22:23 CET.
Prochaines publications programmées : base 19/11 10:13 ; delta 14/11 10:13.
CDP existants : publication locale sur SRV-22 et LDAP AD ; vérifications de publication, réplication et retrieval à refaire après changement.

## Plan de changement après approbation
1. Planifier une courte interruption d'émission de certificats liée au redémarrage de CertSvc ; vérifier dernière sauvegarde CA et plan de retour arrière.
2. Exporter la configuration CRL existante, les CRL publiées, identifiants et empreintes, et l'état des CDP/LDAP depuis deux DC.
3. Paramètres cibles :
    certutil -setreg CA\CRLPeriod Months
    certutil -setreg CA\CRLPeriodUnits 3
    certutil -setreg CA\CRLDeltaPeriod Months
    certutil -setreg CA\CRLDeltaPeriodUnits 1
4. Redémarrer CertSvc seulement après contrôle du périmètre, puis publier les CRL base et delta :
    certutil -crl
5. Lire directement ThisUpdate/NextUpdate et les hachages des nouvelles CRL. Prouver leur publication LDAP et leur téléchargement sur chaque point de récupération, plus la synchronisation du banc LAB.
6. Tester la validation d'un certificat de labo autorisé et les cas négatifs de révocation, notamment sur des clients ayant les CRL en cache. Surveiller l'apparition de CRL delta et la concordance avec la CRL de base.
7. En cas de défaut, restaurer les 4 clés de configuration originales (Weeks/1, Days/1), redémarrer CertSvc, republier, vérifier la distribution et les clients. Ne jamais supprimer les CRL/versions précédentes sans vérifier les dépendances.

## Risques
Plus la CRL est valable longtemps, plus le délai d'actualisation du cache de révocation peut être élevé. L'utilisation d'une delta à un mois ralentit potentiellement la prise en compte d'une révocation ; il faut donc des tests réels, et si une autre fréquence de publication est maintenue, la contrôler séparément.
Une prolongation globale de la CA ne renouvelle pas les certificats clients LAB, qui expirent le 18/11/2026 vers 18:43 CET.
Sources : Microsoft Learn, « Syntaxe CAPolicy.inf » et « Révoquer les certificats et publier les CRL dans AD CS ».
