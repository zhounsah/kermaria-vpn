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
- server/web : npm test, 55/55 PASS apres integration Rust.

Commande reproductible : scripts/Test-RC1-Integration.ps1.
Les preuves originelles des branches restent dans leurs dossiers respectifs.
Ces tests ne demontrent pas un VPN natif unifie ni un deploiement sur VM.

## Avancement de convergence Rust / Speed8 (13 novembre 2026)

- Branche source : codex/rc1-rust-speed8-20261113, livraison fdbce94d.
- Reception : fast-forward local de la branche integration/v08-rc1-20261113
  de 6ca79fbe a fdbce94d. Pas de conflit, aucune modification de main
  ou des machines de production.
- Fonctionnalites recues : rustls-cng 0.7.1 sans export des cles TLS,
  port Wintun local relie au fabric Rust, controle des generations, intentions
  durables Web, approbation separee Ed25519, revocation effective du plan de
  donnees, et protection ACL des archives de staging.
- Preuves de la campagne source sur les 2 VM Speed8 : hub speed8-l3,
  port distant 801, port local 800, ICMP 3/3 par sens, TCP 32768 octets
  verifies, UDP 8/8 par sens ; revocation de politique revision 2,
  retrait de l'IP cliente et refus de reconnexion, persistance au redemarrage.
  Le canal WSS demeure actif. Ces preuves ne constituent PAS une execution
  de toute la campagne native sur le nouveau HEAD d'integration.
- Revalidation locale sur le HEAD integre : script
  scripts/Test-RC1-Integration.ps1 -NoRestore, exit 0. Agent, WPF et API
  Release 0 erreur / 0 avertissement, 105 assertions multiprotocoles,
  selection, tests locaux geres, Winsock, suite Agent, test d'adressage hub
  et 55/55 tests Web PASS.
- Rapport natif original : docs/RC1_RUST_SPEED8_RESULTATS_20261113.md.
  Manifeste : lab/evidence/rc1-rust-speed8-20261113.
- Rust source : 108 tests PASS et quatre tests ignores declares dans
  la campagne originale ; non relances ici.
- RESTE : ouvrir une session Windows interactive pour exercer les boutons
  WPF contre Rust ; campagne de reconnexion reseau explicitement FAIL pour
  automatisation ; edition MAC/ACL native distincte, provisionnement vierge,
  et qualification MSI integrated non prouves.
- Staging : acces trop large du groupe Utilisateurs sur une archive de
  campagne constate et corrige ; runtime tokens remplaces ; pas d'audit
  retroactif permettant d'exclure une lecture precedente. Nettoyage des
  payloads non execute car refuse par politique ; ne pas tenter de le
  contourner sans autorisation appropriee.
## Gates RC1 encore ouverts

P0. KVD2 / pilote NDIS 0.8.1.2 : kernel et agent corriges, WDK Debug/Release,
     InfVerif/Inf2Cat et signatures LAB PASS ; nouveau SYS charge sous Verifier
     sur Windows A. Premier cycle PnP avec nouvelle session et trafic 184 Mb/s
     observe, mais campagne multi-cycle automatique et test negatif natif
     non qualifies. Correctif conserve dans codex/rc1-pnp-recovery-20261113,
     HORS de cette branche RC1. Ne pas commercialiser le pilote.
P0. Parcours Web / moteur Rust / service Windows 0.8.4 Speed8 :
     PASS sur une campagne LAB integree distincte avec trafic IP reel
     bidirectionnel et revocation des donnees signee, avec identite serveur CNG
     non exportable. Les commits Rust ont ete integres par fast-forward
     6ca79fbe -> fdbce94d ; la preuve reste celle de la branche source.
     L'interface WPF visible n'a pas ete exercee sur ce meme banc :
     la qualification produit de bout en bout demeure PARTIAL.
P0. Clippy Rust strict : quatre alertes structurelles conservees,
     dont fonction de proposition de changement de port a dix parametres.
     fmt passe, mais ne pas annoncer lint strict PASS.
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
## Convergence UX et lecture des hubs (13 novembre 2026)

Le cahier des charges produit est confirme : un hub est une destination
logique commune pour les protocoles que la politique autorise, avec une
identite, des droits et des transports differents. Aucun protocole
n'est ajoute implicitement depuis le catalogue global.

Commits integres sans conflit :
- bc69539f : selection WPF hub -> protocole autorise -> profil et
  diagnostic plus utile ; panneau d'adaptateurs clarifie.
- 4a5ff57d : nouveau GET Rust /internal/v1/hub-protocols
  derive de la politique signée, proxy Control API role admin
  /api/v1/engine/hub-protocols, affichage Web page Hubs, acces visible
  a l'editeur de cartes L2/L3 de la console Web.

Resultats observes sur la branche integree :
- scripts/Test-RC1-Integration.ps1 -NoRestore : exit 0,
  builds Agent/WPF/API sans erreur ni avertissement,
  controles locaux et multiprotocoles PASS, 61/61 tests Web.
- Tests WPF supplementaires : PASS, un hub pour QUIC/WireGuard,
  isolement entre organisations et pas de permission implicite.
- Cargo test kvp-server --lib : 25/25 PASS, y compris refus
  d'un jeton incorrect, autre organisation et absence de
  politique signee ; cargo check kvp-server : PASS.
- Web TypeScript/Vite build PASS.

Limites reelles (aucun PASS natif revendique pour ce nouveau HEAD) :
- Pas de nouveaux binaires installes dans les VM Speed8.
- La politique LAB du client Speed8 est expiree depuis 07:49:58
  Europe/Paris le 13 novembre, et la revocation de donnee issue de
  la campagne precedente est persistante en revision 2.
- Le serveur Rust a ete arrete lors du retour au baseline : il faut
  une nouvelle campagne autorisee et une revision signee MONOTONE,
  sans reinstaller la revision 1 ni effacer le journal anti-rejeu.
- L'endpoint expose une liste d'autorisations effectives en lecture
  seule, PAS encore un assistant de signature des AllowedProtocols.
  Le L2TP/IPsec Windows RAS n'utilise pas encore ce contrat Rust.
- Les commandes reelles de creation de cartes dans la console Web
  passent par le brouillon central, la publication, l'ordre
  d'application et les observations du poste. Pas de preuve
  native d'une nouvelle carte dans ce lot ; pas de creation
  locale directe lorsque manage_adapters=false.
- Aucun MSI RC1 integre, aucune recette WPF visible contre ce HEAD.
- L2 KVD2 PnP 0.8.1.2 reste dans la branche dediee, PARTIAL.

Source technique et resultats :
docs/RC1_HUB_UX_DIAGNOSTIC_20261113.md
