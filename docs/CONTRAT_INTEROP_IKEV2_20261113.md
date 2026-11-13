# Phase 12.4 — contrat de qualification IKEv2/IPsec

13 novembre 2026, Europe/Paris. **PARTIAL : contrats et code Windows testés localement ; aucune nouvelle session IKEv2 native qualifiée dans ce lot.**

## Portée

Ce contrat précise le parcours existant `ManagedNativeSession` / `WindowsRasEngine`
et `RrasLifecycle`. Il ne confère aucun droit, ne remplace pas une politique
signée et n'active aucun rôle RRAS. Le module Rust `kvp-ikev2-readonly` reste
une préadmission consultative historique, distincte du fournisseur Windows.

## Invariants à vérifier

| Frontière | Contrat attendu | Preuve locale du lot / limite |
| --- | --- | --- |
| Choix du fournisseur | `ikev2` sélectionné explicitement, profil correspondant, aucun repli vers Kermaria, L2TP ou WireGuard lors d'une relecture/reconnexion | Matrice 4 × 4 et garde `RequireSelected`, raccordée au contrôleur et aux trois chemins de résolution. Test de contrat ; course IPC/SCM native non exercée. |
| Identité et autorité | Identité Windows explicite ; configuration machine et droits liés à organisation, machine, utilisateur, hub, certificat, révision et bail | Mécanismes existants ; aucun nouvel enrôlement, certificat, consentement ni appel au véritable signataire. |
| Profil RAS | PBK protégé et empreinte attendue ; stratégie IKEv2 seule ; refus du profil automatique, des scripts, du rejeu de credentials et de la route par défaut | Suite RAS : 96 contrôles locaux, dont lecture ACL de `C:\`, sans appel RAS ni réseau. |
| Projection cryptographique | Chemin certificat machine et AES-256 ; erreurs de négociation et méthodes différentes refusées ; association parent à la session RRAS exacte | Suite transport : 79 contrôles synthétiques. Une projection seule ne prouve pas la chaîne, la révocation, l'intégrité ESP, le DH ni les deux pairs : recette native nécessaire. |
| Confirmation centrale | Confirmation mTLS et validation du bail signé avant observation de session établie | Ordre testé sur doubles par `ManagedNativeBootstrap`. Aucun serveur mTLS distant n'est qualifié. |
| Observation publiée | Protocole/transport concordants, preuve native présente et négociée, IfIndex et IPv4 exacts avant lecture des routes/DNS et publication des compteurs | Nouveau garde dans `ActiveSessionEvidence.Capture` ; refus des preuves d'un autre fournisseur, d'une autre interface/adresse, absentes ou non négociées. Tests locaux, sans requête OS dans les cas refusés. |
| Réseau et fermeture | Droits IPv4 privés exacts, aucune route par défaut implicite, nettoyage des seules ressources détenues ; fermeture incertaine en quarantaine | Contrats réseau/transport existants et tests sur doubles. Aucune route, règle NRPT, SA IPsec ou connexion réelle créée/retirée. |

## Qualification progressive restante

1. Identifier précisément client et serveur KVP de laboratoire, leur réseau privé,
   les binaires, l'état initial et un retour arrière vérifié. Aucune modification
   SRV-24/25, AD, GPO, VLAN ou SoftEther dans cette mission.
2. Obtenir identité, chaîne/CRL et autorisation courantes par une voie explicitement
   autorisée. Le refus du véritable signataire Rust et de son journal rev3 reste
   applicable ; aucune relance ou substitution de signataire dans ce lot.
3. Relier la même tentative `ikev2`, organisation, hub, machine, certificat,
   révision et bail aux deux vues natives. Observer les SA négociées et la
   validation des certificats/révocation, puis un trafic aller-retour identifiable
   sur l'interface exacte. Un ACK, `Connected` RAS ou des compteurs seuls sont
   insuffisants pour cette preuve.
4. Exercer mauvais certificat/protocole/hub, expiration, révocation, coupure,
   changement de profil pendant une demande, puis reconnexion. Vérifier refus
   d'un autre protocole sans nouvelle intention et retrait exact des ressources.
5. Conserver les preuves natives et les résultats négatifs avant de qualifier
   l'interopérabilité. La HA et la continuité applicative exigent une campagne
   séparée avec fencing observé.

## Reproduction locale

Depuis le worktree : `./lab/s11-s12-sol-terra/Validate-Local.ps1`.
Les [codes de retour et horodatages](../lab/evidence/s11-s12-sol-terra-20261113/validation.json)
pointent vers les sorties brutes RAS, RRAS, sélection et multiprotocole.
Ce script n'effectue aucun enrôlement ni lancement de connexion native.
