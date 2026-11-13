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

P0. KVD2 / pilote NDIS 0.8.1.2 : noyau et agent corriges, WDK
     Debug/Release, InfVerif/Inf2Cat et signature LAB PASS.
     Qualification sur Windows A sous Driver Verifier : 3/3 cycles
     PnP complets (reconnexion 1,46 a 1,54 s), 15/15 pings,
     six TCP post-reprise positifs au premier essai, PID 8076 stable.
     Debit TCP descendant 60 s : 62,18 puis 60,35 Mb/s sur la
     meme campagne, sous la reference historique ~95,60 Mb/s ;
     non-regression de performance PAS demontree. Correlation KVR1
     cote pair et sonde negative native sous SID restent ouvertes.
     Preuves et code du banc sur fix/rc1-pnp-multicycle-20261113,
     commit b683a8b9. Le correctif pilote reste HORS de cette
     branche de produit RC1. Pas de distribution publique NDIS.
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
## Modèle de protocoles global et correction de l'UX (13 novembre 2026)

### Décision d'architecture de référence

TOUS les hubs utilisent le même catalogue global de protocoles
implémentés ; aucun protocole n'est activé, interdit ni choisi
PAR LE HUB. Le client choisit UN protocole par connexion.
Des sessions distinctes de protocoles différents peuvent rejoindre
simultanément le même hub. Les droits d'organisation, d'identité,
de profil de connexion et d'accès au réseau restent vérifiés.

### Rectification de l'implémentation

- Le filtre HubSelection.Protocols(info, hub) était faux :
  le catalogue est maintenant obtenu globalement depuis le service.
  Le hub choisi ne modifie pas la liste globale.
- Les endpoints Rust et Control API « hub-protocols », la page de
  « protocoles autorisés par hub » et leurs tests ont été supprimés.
  Ils interprétaient à tort des droits de session individuels
  comme une permission de protocole configurable sur le hub.
- WPF : hub de destination + UN protocole global + profil client
  compatible. Pas de connexion sans authentification/profil,
  mais absence de profil n'est PAS un refus au niveau du hub.
- Console Web : message d'architecture globale sur la page Hubs ;
  accès plus visible à la configuration existante des cartes L2/L3.
- Les permissions cryptographiquement signées d'accès aux sessions,
  la révocation, l'isolation des organisations, le routage et les
  ACL ne sont ni supprimés ni affaiblis.

### Limites ouvertes

- La disponibilité réelle de chaque moteur (QUIC, WireGuard,
  IKEv2, L2TP/IPsec) doit être mesurée globalement par le service ;
  un protocole implémenté dans le catalogue n'est pas nécessairement
  installé, joignable ou doté d'un profil client valide.
- Les protocoles L3 natifs doivent être attachés au réseau du hub
  sans inventer une sémantique L2 pour les routeurs standard.
- Speed8 reste soumis à expiration d'autorisation LAB,
  révocation signée persistante et serveur Rust arrêté après
  la campagne précédente. Aucun clic WPF sur ce nouveau HEAD
  n'est qualifié.
- Les cartes réseau ne sont pas créées arbitrairement depuis WPF
  quand manage_adapters=false ; publication centrale et
  vérification Windows nécessaires.
- Aucun MSI intégré ni déploiement de production dans cette étape.

Rapport de correction :
docs/RC1_HUB_UX_DIAGNOSTIC_20261113.md
## Qualification native L3 et demande WPF — 13 novembre 2026

### Administration centrale -> adaptateur Windows

- Sur KVP-MANAGED-CTRL-LAB, Control API LAB du client Speed8
  enrolled, online, révision désirée/appliquée 3, sans opération
  en attente au début de la recette.
- Configuration centrale rev4 publiée HTTP 202 : ajout de
  Kermaria RC1 L3 Test, ID
  72602872-cfbc-480d-a619-51635aaad1d8,
  génération 4. L'adaptateur et le profil initiaux sont conservés.
- Ordre idempotent 49d7deb5-b98c-4526-abef-4fcec303b4dc :
  HTTP 202 pending puis APPLIED. L'API rapporte desired/applied 4
  et deux adaptateurs present.
- Vérification indépendante dans Windows (KVP-SPEED8-CLI),
  Get-NetAdapter : Kermaria RC1 L3 Test, interface Wintun
  {93DC21EF-2525-AED6-B57C-73F9F45A0EBB}, ifIndex 21,
  Disconnected ; Kermaria Speed8 L3 original maintenu ifIndex 6.
- Verdict création L3 : PASS natif pour le provisionnement.
  Aucune connexion ou trafic sur la nouvelle interface n'est
  revendiqué.
- Pas de pilote NDIS Kermaria présent dans Speed8 : L2 NON
  qualifié ici. Le correctif KVD2 reste dans sa branche partielle.

### Demande client WPF et approbation par Web

- eed41034 + e7cfa46e intégrés : WPF Demander une carte L2/L3,
  export JSON temporaire untrusted_request_only ; console Web
  peut importer un brouillon borné pour organisation/poste/enrôlement,
  sans commande automatique. Signature/identité de la demande
  non attestée : il appartient à l'administrateur d'approuver.
- Build WPF Release PASS, tests WPF PASS, console Web 59/59 PASS
  et Vite/tsc PASS.
- UI WPF self-contained de test publiée sur Speed8 après échec
  framework-dependent (.NET global absent). Exe de test SHA256
  C16ABC92824D10D95E9778693BCA5EFA2FD4619BC72BCDECCAE9BF35F5C801D3.
- UI Automation a observé la fenêtre Kermaria VPN et le menu
  Adaptateurs dans la session graphique 1 ; le contenu des
  fenêtres est resté blanc dans les captures natives.
  Verdict du clic et export : PARTIAL / NON QUALIFIÉ.
- L'exécutable officiel WPF 0.8.4
  C:\Program Files\Kermaria VPN\Kermaria.L3Active.Client.exe
  a été restauré en session 1 (PID 4544 au contrôle), sans
  modifier le MSI, les services ni les deux cartes Wintun.
  Tâches temporaires UIA supprimées ; les captures restent
  dans les dossiers LAB de recette.

### Réactivation de Rust

- La politique signée Rust rev2 est expirée depuis 11:01:02
  Europe/Paris le 13 novembre et révoque encore le certificat
  client SHA256
  f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0.
  Son hash historique est
  79FF4E4B0895AFC9F334487B47062898340B6F2A9D5220AD77C542C64A3E5444.
  Le moteur Rust est arrêté après restauration du baseline.
- Les outils de signature existants refusent une proposition
  depuis une base expirée. Aucun rétablissement de session
  QUIC/mTLS, ni émission de politique rev3, n'a été exécuté.
- Prototype isolé e6891b4e sur feat/rc1-signed-recovery-20261113
  : outil de reprise LAB avec signature Ed25519 et ancre HMAC.
  Tests de code PASS, mais émission réelle NON validée et non
  intégrée ici. Le vrai signer-journal reste à rev2, aucune
  politique rev3 n'existe.
- Interdiction de rejouer rev1, d'effacer l'anti-rejeu, de
  recopier la clé TLS ou de forcer une approbation qui n'a pas
  été établie. Il faut qualifier le nouveau circuit de
  ré-autorisation et son checkpoint externe avant la recette
  WPF Connect/Disconnect avec trafic réel.

### Bilan

PASS : administration Web/Control API -> création L3 native.
PASS code : demande WPF/publication Web, isolation et validation.
PARTIAL : rendu et clics WPF, demande pleinement authentifiée.
BLOCKED : reconnexion Rust QUIC/mTLS tant que rev3 signée/validée
et moteur ne sont pas en place.
NON QUALIFIÉ : carte L2 native et MSI RC1 unifié.

Détail : docs/RC1_ADAPTATEURS_DEMANDE_WPF_20261113.md.