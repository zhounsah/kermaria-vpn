# SRV-25 — accès extérieur L2, préparation du serveur

Intervention du 23 novembre 2026. Périmètre autorisé pour le moteur Kermaria, la recette L2 sur RDC-07 et une seule entrée WAN distincte de SSTP.

- Sauvegarde privée des quatre fichiers de provisionnement avant mise à jour. Les MSI 1.0.27 et 1.0.28 sont disponibles dans le répertoire de maintenance protégé sur SRV-25. Empreintes et signatures vérifiées avant installation.
- Mise à niveau MSI en mode silencieux sous LocalSystem avec conservation des données. Code `0`, manifeste installé `1.0.28`, commit `bc5050939641f1f388fe76931a06cba5fcbf3fcf`. Le service de gestion répond en boucle locale. Le moteur est encore arrêté à cette étape.
- Les empreintes des journaux et des fichiers de l’autorité prélevées avant mise à niveau concordent après installation. Les processus RRAS, SSTP et le propriétaire de l’écoute TCP 443 correspondent à l’état initial.
- Le vérificateur public du 1.0.28 a confirmé la signature de la politique expirée de l’organisation principale et l’égalité du point de contrôle enregistré et de la révision 1. Aucun appel de signature effectué à cette étape. Le pont de la politique vise le VLAN 61 et sa carte est active. Le compte Windows utilisé sur RDC-07 correspond à une liaison AD L2 existante et à la MAC de l’une des cartes TAP installées.

La reprise et la recette interne attendent l’ouverture de la session administrateur de la console. Le fichier PFX existant exige un déverrouillage. Aucune entrée WAN ou DNS n’a été créée à cette étape.
