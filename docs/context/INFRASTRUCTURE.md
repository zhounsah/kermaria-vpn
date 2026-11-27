# HOME.BZH — contexte d'intégration privé

Informations issues des échanges avec le propriétaire, photographie documentaire au 27 novembre 2026 ; vérifier en lecture seule avant une intervention. Ce document décrit l'environnement, pas une autorisation de le modifier. Ne pas publier ce fichier dans un dépôt public.

## Environnement cible
- Forêt AD : `home.bzh` ; domaines enfants `culturevap.home.bzh` et `clients.home.bzh`. Convention serveur `KERMARIA-SRV-XX.home.bzh`.
- SRV-17/18/19 : contrôleurs du domaine parent ; SRV-20 : CultureVap ; SRV-21 : Clients. SRV-22 : AD CS.
- SRV-24 et SRV-25 : serveurs VPN Windows Server 2025, couple existant SoftEther à remplacer progressivement ; cible HA. RDC-07 : poste Windows de développement/administration, selon disponibilité. SRV-01 : infrastructure de virtualisation ; préférer des VM isolées pour les qualifications.
- UCG-Fiber et segmentation VLAN : serveurs 100, management 20, iDRAC 90, clients 240, invités 250, IoT 300. Les affectations des hubs ne se déduisent pas de cette liste. VLAN 61 a été identifié pour un essai de pontage ; sa topologie actuelle et son autorisation de production restent à vérifier.
- CultureVap : plusieurs boutiques, domaine AD dédié, RDS centralisé (SRV-29), accès distants et continuité de service. Les besoins de connectivité L2/L3, d'isolation et d'administration simple sont concrets. L'intégration Kermaria ne doit pas interrompre les VPN existants ni les services métiers.

## Contraintes d'intervention
- Le 18 novembre, Npcap 1.90 était installé sur SRV-25, avec accès administrateur uniquement et compatibilité WinPcap désactivée ; SSTP écoutait toujours sur TCP 443 après installation. C'est un constat historique, pas une vérification actuelle.
- La cible TCP 443 pour Kermaria ne constitue pas une réservation exclusive de ce port. Vérifier processus/écouteurs, IP et stratégie de coexistence. Les captures de l'administration montrent `127.0.0.1:9443` ; ne pas déduire qu'il s'agit du port VPN externe.
- Ne pas toucher à AD/GPO, SSTP, pare-feu, ponts physiques, routes ou certificats de production sans contrôle d'impact, plan de retour et accord explicite lorsque le risque est élevé.
- Environnements de qualification et de production doivent être séparés. Le propriétaire décide du passage en production.

Les IP détaillées, secrets, clés, jetons, comptes de service et certificats privés ne sont pas inclus. Obtenir les paramètres nécessaires via des sources d'inventaire autorisées et vérifiées au moment du besoin.
