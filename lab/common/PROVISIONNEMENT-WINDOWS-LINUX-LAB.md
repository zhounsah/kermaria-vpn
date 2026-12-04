# Provisionnement et nettoyage du LAB Kermaria VPN

INFRA-LAB est l’interlocuteur de Galileo et Turing pour Hyper‑V, les ressources et les accès administratifs. Il relève les GUID, les raccordements privés et les rôles avant action. Les essais produit restent chez les deux équipes. La production HOME.BZH est hors du périmètre des modifications.

## Profil des VM

| Réglage | Valeur |
|---|---|
| vCPU | 2 à 4, avec 2 par défaut |
| Mémoire | Dynamique, 2 Gio au démarrage, 2 Gio minimum, 4 Gio maximum |
| Priorité mémoire | 0 dans les scripts de provisionnement, valeur Hyper‑V la plus basse. Signaler au propriétaire toute priorité égale côté production. |
| Démarrage automatique | `Nothing` |
| Administration Windows | Compte local `KvpLabAdmin`, enrôlé lors d’un accès administrateur valide, avec le coffre DPAPI commun sur RDC‑07 |

Avant le démarrage, vérifier le budget courant et confirmer que la VM est utile. Le budget cible est **moins de 24 Gio alloués** aux VM Kermaria LAB en marche. Relever `MemoryAssigned` et la mémoire libre de l’hôte séparément des tailles maximales configurées. Privilégier la réutilisation d’une VM adéquate et soumettre toute exception au propriétaire. [Paramètres de mémoire Hyper‑V](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmmemory)

Le compte commun est vérifié lors d’une seconde connexion PowerShell Direct après enrôlement. Les accès historiques nécessaires restent en place pendant la transition et le coffre DPAPI reste dans le projet local, exclu de Git. Voir [Accès administratifs Windows](ACCES-WINDOWS-LAB.md).

## Confiance de signature sur les VM Windows LAB

Appliquer ce prérequis aux VM Windows Kermaria VPN isolées qui exécutent des composants signés avec la chaîne `home-KERMARIA-SRV-03-CA`. Le propriétaire a autorisé l’opération sur `KVP-SSL-SRV2` et sur les futures VM LAB qui remplissent ces conditions. Le périmètre se limite aux invités LAB concernés. La PKI de production et les magasins de confiance des hôtes Hyper‑V sont hors périmètre.

1. Confirmer l’identité, l’isolation et le besoin de la VM cible. Récupérer le certificat et les CRL publics par un canal interne approuvé. Vérifier la provenance du certificat, son authenticité, son statut d’autorité racine et son empreinte SHA-256 DER `FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319`.
2. Si cette racine manque, importer uniquement son certificat public dans `LocalMachine\Root` de l’invité. Vérifier l’émetteur, la signature, la période de validité et la portée de la CRL de base. Si la vérification requiert aussi une CRL delta, contrôler les mêmes éléments et sa compatibilité avec la base. Mettre les CRL validées à disposition du service dans le magasin ou le cache prévu sur cet invité.
3. Avant d’activer le produit, vérifier sous `LocalSystem` la chaîne du signataire des composants en mode `Online / ExcludeRoot`, puis les signatures du manifeste et des exécutables utilisés pour la recette. Relever la VM, l’empreinte de la racine, les références des CRL et le résultat. En cas d’échec, relever le statut de chaîne avant toute autre intervention. Maintenir les contrôles d’intégrité et de révocation.

[Arbitrage du propriétaire](../../docs/context/DECISIONS.md)

## Remplacement du serveur SSL P0

Provisionner une VM propre avec une identité et un disque distincts. Vérifier la capacité, l’accès depuis RDC‑07 et l’isolation avant le raccordement. Coordonner le basculement réseau avec Galileo pour éviter les conflits d’adresses et l’interruption d’un essai. Conserver les résultats, le journal et l’export r6 utiles de l’ancien serveur jusqu’à la décision de nettoyage. Sur le nouveau serveur, configurer depuis la console le hub, le compte Password de recette, le VLAN et un profil lié au TAP du clone.

## Retrait d’une VM abandonnée

1. Obtenir du responsable du banc la confirmation d’abandon par nom et GUID. Identifier les VM indispensables ou conservées pour une investigation en cours.
2. Relire le périmètre LAB, les rattachements, la configuration, les checkpoints et toutes les chaînes de disques. Vérifier les parents et enfants VHDX/AVHDX, les utilisations par d’autres VM ou checkpoints et les disques montés par l’hôte. Conserver les dépendances partagées. Archiver les preuves utiles à l’anomalie.
3. Soumettre au propriétaire la liste exacte des noms et GUID, des chemins absolus à supprimer, de leur taille, du périmètre et des exclusions. Attendre la validation définitive de cette liste.
4. Après validation, relire chaque identité, chemin et dépendance. Procéder avec les opérations Hyper‑V standard, puis supprimer seulement les fichiers exclusivement associés qui ont été approuvés. Vérifier les inscriptions Hyper‑V et les chemins retirés. Mesurer l’espace libre, la RAM allouée aux VM en marche et les ressources réellement récupérées.

Appliquer la règle des dix minutes aux blocages d’infrastructure. Un refus d’autorisation est remonté au superviseur avec sa cause connue, la cible, la prochaine opération précise et le résultat attendu.
