# Pilote / cartes Ethernet virtuelles Windows — étude et implémentation

## Besoin précis
- Installer un **pilote Kermaria** une seule fois, provisionner N cartes virtuelles root-enumerated (ou méthode WDK équivalente), chaque instance visible dans `Get-NetAdapter`, `ncpa.cpl`, paramètres Windows.
- Créer, supprimer, nommer, activer/désactiver l'instance à la demande, persister sa configuration (GUID, MAC unique et stable, IP/DNS/MTU optionnels), exposer compteurs et état du lien.
- Interface utilisateur ↔ service via IPC ACL ; pas de droit admin requis pour simplement connecter un profil déjà autorisé. Provisionnement des pilotes/instances exige l'élévation uniquement quand nécessaire.
- Une carte Ethernet L2 doit transporter trames ARP/DHCP/IPv4/IPv6 et multicast/broadcast ; interface TUN seule n'est pas équivalente.

## Références de faisabilité
1. **NDIS Virtual Miniport Driver** (sample Microsoft, 26/05/2026) : multipliabilité des instances démontrée, mais **explicitement pédagogique et non production** : https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/ndis-virtual-miniport-driver/
2. **NetAdapterCx KMDF et UMDF** : UMDF Ethernet documenté à partir de Windows 11 24H2, prise en charge Windows Server 2025 à **confirmer explicitement** ; ne pas la supposer : https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/
3. **Driver signing / WHCP** : vérifier les exigences actuelles Microsoft ; signature de test uniquement en VM labo et jamais désactivation des protections sur postes réels : https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings

## Preuves de faisabilité demandées à Codex
1. Matrice : Windows 11 24H2+/26H2, Windows Server 2025, Secure Boot, HVCI, WDK support, signatures, licence et maintenance.
2. ADR : choix `NDIS miniport` vs `NetAdapterCx KMDF` vs `UMDF NetAdapterCx` (celui-ci uniquement si plateforme réellement supportée). Le modèle doit supporter **Ethernet L2**, pas TUN-only.
3. Projet de pilote en labo / revue de sample : création de deux instances sur **une VM dédiée** avec nommage, GUID/MAC et fonctionnement local. Si impossibilité de test sur l'environnement Codex, ne pas déclarer réussite.
4. Tests de cycle de vie : création/suppression répétée, redémarrage, veille/réveil, 0 perte de connectivité physique, MTU, coexistence avec adaptateurs SoftEther.
5. Spécification IPC service↔pilote : version, validation buffers, tailles, contrôle accès, signalisation d'erreurs, débit, thread safety.
6. Dossier de signature de production, vérifications Windows Security et HLK/WHCP applicables ; aucun contournement.

## Non-objectifs
- Ne pas modifier le pilote SoftEther, ne pas réutiliser son binaire en le renommant, ne pas copier son code sans analyse GPL/licence.
- Ne pas installer sur RDC-07 ni SRV-24/25 lors du prototype. Utiliser VM lab distincte.
- Ne pas faire d'opération sur des adaptateurs physiques avec une interface incorrecte ou une sélection approximative par nom.
