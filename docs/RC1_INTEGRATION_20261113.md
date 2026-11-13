# Kermaria VPN 0.8 RC1 — Integration initiale (13 novembre 2026)

## Statut

BRANCHE DE CONVERGENCE EN COURS : pas encore une release candidate qualifiee.

Branche locale : integration/v08-rc1-20261113
Worktree : .codex/worktrees/v08-rc1-integration
Point de depart : codex/v08-web-wpf-integration-20261113, 9b992a59.
Les branches originales, les machines de production et main restent inchanges.

## Integre dans le code

1. Client Web/WPF 0.8.4 valide dans le laboratoire Speed8 (heritage du point de depart).
2. Six commits multiprotocoles repris selectivement de codex/v08-multiprotocol-20261113 :
   43190fa1, 15cfcf64, cccc0107, 15117bef, e3777082 et d85f72be.
3. Deux commits de banc Web -> Rust repris de claude/v11-integration-20261113 :
   8330c403 et 4c53b0f7.
4. Conflits de code resolus en preservant les operations du controle gere WPF,
   les commandes SessionStatus/ProtocolStatus, l'observation native et les protections
   d'expiration/liaison d'interface Wintun.
5. Les deux conflits de documentation historique sont conserves cote branche de base ;
   les nouveaux rapports autonomes multiprotocole et sprint 11 sont presents.

## Gates de code observes pendant l'integration

- Kermaria.Agent Release : compilation PASS, 0 erreur / 0 avertissement.
- Kermaria.ControlApi Release : compilation PASS, 0 erreur / 0 avertissement.
- Kermaria.L3Active.Client WPF Release : compilation PASS, 0 erreur / 0 avertissement.
- Kermaria.Agent.Tests : --multiprotocol PASS (105 assertions).
- Kermaria.Agent.Tests : --native-socket-binding PASS (Winsock local sans trafic).
- Kermaria.Agent.Tests : --protocol-selection PASS.
- Kermaria.Agent.Tests : --managed-local PASS.
- Kermaria.Agent.Tests : suite par defaut PASS.
- Kermaria.ControlApi.IntegrationTests : --native-hub-address-plan PASS.
- server/web : npm test, 50/50 PASS.

Commande reproductible : scripts/Test-RC1-Integration.ps1.
Les preuves originelles des branches restent dans leurs dossiers respectifs.
Ces tests ne demontrent pas un VPN natif unifie ni un deploiement sur VM.

## Gates RC1 encore ouverts

P0. KVD2 / pilote NDIS 0.8.1.1 : preuve native existante mais cycle PnP FAIL
     (revoke_unconfirmed apres KVX1 refuse). Ne pas inclure dans un MSI RC1
     suppose fonctionnel avant correction et nouveau test.
P0. Administration Rust complete : le parcours Web -> moteur Rust est prouve
     en loopback sur une campagne separee ; le controleur Speed8 parle encore
     a un pair QUIC Windows LAB_ONLY, pas au moteur Rust de production.
P0. Signature CNG non exportable du serveur Speed8 : ne jamais exporter la
     cle pour contourner l'incompatibilite PKCS#8. Concevoir un fournisseur
     de signature Windows / une identite serveur distincte approuvee,
     puis verifier handshake mTLS et revocation de donnees.
P1. Premiere installation vierge : certificat machine, profil signe et
     enrôlement doivent pouvoir etre provisionnes sans prereglage manuel.
P1. Protocoles standards : WireGuard a une preuve native isolee ; IKEv2 et
     L2TP/IPsec gardent les preuves historiques, pas une validation dans
     la chaine gerée RC1.
P1. Distribution Windows : pilote NDIS officiellement signe absent ;
     ne pas revendiquer une distribution publique.
P1. Actualiser et qualifier le cycle de certificats/CRL des bancs une fois
     le controleur integre ; ne pas fusionner les secrets dans Git.

## Strategie

Ne pas fusionner globalement des branches divergentes. Rapprocher les commits
par perimetre, restaurer une couverture de test commune, puis lancer une
qualification native unique sur des binaires dont les empreintes correspondent
au commit integre. Pas de merge vers main avant gates P0.