# Mission Codex — finaliser Kermaria VPN phases 11 et 12

**Date de passation :** 13 novembre 2026, Europe/Paris.
**Dépôt :** C:\Users\zhounsah\Documents\Dev\Kermaria VPN
**Point de départ :** main, commit a01b299e330907735b4c538e26e4c592884cccea.
**Objectif :** finir les six sous-phases et produire une qualification native de bout en bout, pas uniquement des builds ou des tests simulés.

## Références à lire en premier
- AGENTS.md (règles permanentes du projet)
- docs/CLOTURE_PHASES_11_12_20261113.md (gates de sortie)
- lab/s11-s12-finalisation/Read-KvpNativePrerequisites.ps1
- lab/evidence/s11-s12-native-readiness-20261113/hyperv-prerequisites.json (prévol initial)
- lab/evidence/s11-s12-native-readiness-20261113/recheck-20261113-2250.json (nouveau prévol factuel du 13/11)
- docs/RAPPORT_PHASES_11_12_SOL_TERRA_20261113.md si disponible

## État nouveau validé sur KERMARIA-SRV-01
Le commutateur KVP-SPEED8 est de type Private ; les quatre VM LAB qui y sont raccordées sont Running et leur heartbeat Hyper-V est OK :
KVP-MANAGED-CTRL-LAB, KVP-NATIVE-WIN-GW-20261110, KVP-SPEED8-CLIENT-20261110, KVP-SPEED8-SERVER-20261110.
Un checkpoint nommé KVP-S11S12-PRE-20261113-2245 existe sur chacune des quatre VM. La VM serveur Speed8 a été redémarrée.
La tâche hôte KVP-LAB-SignedCRL-Sync-20261111 était OK à 22:45 CET et les deux réplicas LDAP concordaient. CRL base NextUpdate le 19/11 à 22:23 ; delta NextUpdate le 14/11 à 22:23 ; certificats LAB arrivant à échéance le 18/11 vers 18:43 CET (dates à revalider dans les invités).
Le nouveau prévol est dans recheck-20261113-2250.json. Il complète, sans effacer, le prévol historique NO-GO.

## Ordre opérationnel
1. Vérifier le HEAD, l'état Git, les worktrees et les changements non liés. Préserver tout travail existant. Créer une branche ou un worktree dédié.
2. Confirmer les autorisations d'accès invité par le chemin normal déjà approuvé. Ne pas contourner une authentification refusée et ne pas extraire de secrets.
3. Vérifier côté client/contrôleur LAB les certificats, CRL fraîches, service, enrollement, listener WSS mTLS et politique réseau signée valide. En cas d'approbation de signature manquante, rester NO-GO et continuer les travaux indépendants.
4. Phase 11.1 : console Web -> API -> service Windows -> accusé de révision réellement appliquée, identité et autorisations cohérentes.
5. Phase 11.2 : deuxième adaptateur Wintun, configuration L3 admise, routes/DNS split sans route par défaut, trafic bidirectionnel et rollback exact sans toucher aux règles étrangères.
6. Phase 12.2 : Always On au démarrage machine, coupure/rétablissement, expiration/révocation, absence de reconnexion en état incertain, nettoyage OS réellement qualifié.
7. Phases 12.1 et 12.4 : tester réellement QUIC, WireGuard, IKEv2/IPsec et L2TP/IPsec lorsque concernés, prouver négociation, session authentifiée et trafic, sans repli implicite.
8. Phase 12.3 : HA en LAB avec deux noeuds et un témoin indépendants, quorum, fencing, absence de double propriétaire et bascule avec transfert réel.
9. Mesurer les débits à travers le vrai tunnel Kermaria (iperf3 dans les deux sens, RTT/pertes/CPU), comparés au TCP direct et à WireGuard. Ne jamais présenter le débit du vSwitch comme débit VPN.
10. Conserver les preuves datées par sous-phase, corriger les défauts et publier un bilan PASS/PARTIAL/BLOCKED avec commits et critères non satisfaits.

## Frontières impératives
Phase 10 suspendue : ne pas toucher WDK/NDIS/signature du pilote. Aucun changement des serveurs de production SRV-24/25, GPO, VLAN, SoftEther, AD, réseau ou postes réels.
Le refus antérieur du signataire Rust rev3 doit être respecté ; ne pas chercher un autre compte, hôte ou moyen de signer à sa place.
Les checkpoints sont des garde-fous LAB, non une preuve de restauration testée. Ne pas les restaurer sans analyser l'impact. Ne pas désactiver Secure Boot, les contrôles de révocation ou les exigences cryptographiques.

## Critère de fin
Les phases ne sont « terminées » que si chaque sous-phase visée dispose de preuves natives E2E reproduisibles. Un test local PASS, une compilation, un statut service Running ou une simulation ne suffisent pas.
