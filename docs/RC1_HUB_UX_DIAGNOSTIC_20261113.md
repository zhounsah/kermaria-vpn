# Kermaria VPN - Diagnostic Hub / WPF / adaptateurs (13 novembre 2026)

## Regle produit cible

Le hub est une destination logique (organisation, hub_id), et non un hub par protocole.
Il autorise un ensemble de protocoles ; le client ne voit que l'intersection entre
les protocoles autorises sur le hub, les droits de son identite et les profils
effectivement attribues. Le catalogue des moteurs disponibles ne cree aucun
droit implicite. QUIC/TLS, WireGuard, IKEv2 et L2TP/IPsec peuvent donc
terminer sur le meme hub logique via des gateways/terminaisons specifiques.
La difference entre L2 et L3, la segmentation et les ACL doivent rester explicites.

UX cible : choisir hub, puis protocole autorise, puis profil d'acces.
Ne jamais deduire un hub du nom DNS du serveur si l'information est absente.

## Lecture LAB Speed8 effectuee

- Windows client : service VPN Running ; carte Kermaria Speed8 L3 presente
  mais deconnectee.
- Configuration managed-machine.json : revision 3 desired et applied,
  un adaptateur L3 et un profil. Always On central active.
- Droits : use_vpn=true ; manage_adapters=false ;
  manage_profiles_and_assignments=false ; manage_always_on=false.
- Autorisation LAB signee speed8-authorization.json :
  expire le 13 novembre 2026 a 07:49:58, heure de Paris.
  Ce droit est expire au moment de la capture ; nouvelle admission impossible
  pour le profil qui en depend.
- Controleur KVP-MCTRL-LAB : Control API en ecoute, mais aucun processus
  serveur Rust QUIC actif pendant le controle. Le banc a ete restaure apres
  la campagne de revocation.
- D'autres interdictions peuvent coexister (revocation signee revision 2,
  contraintes Always On). Le message generique WPF ne les distingue pas :
  ne pas affirmer que seule l'expiration a provoque ce clic precis.

## Changements codes dans la branche UI

Branche fix/rc1-hub-client-ux-20261113, base 9e8b9b7f.

- WPF lit le Hub deja fourni par le service dans ses profils.
- Selection hub puis protocoles effectivement attribues, puis profil.
- Isolation stricte par organisation + hub.
- Les profils sans hub explicite ne reçoivent aucun hub invente.
- Message de refus plus informatif, sans inventer une cause.
- La fenetre des adaptateurs explique leur creation centralisee,
  pilotee par politique signee, et ne simule pas un bouton Create.
- Compilation WPF Release PASS, zero avertissement/erreur.
- Tests WPF locaux PASS (deux protocoles sur meme hub,
  droits inter-organisations et refus d'un protocole absent).

Ni nouvelle installation VM, ni nouveau MSI, ni recette GUI native
ne sont revendiques dans ce chantier.

## Suite P0/P1

P0 : relancer un banc Rust Speed8 via une revision signee nouvelle et
explicitement autorisee ; ne pas effacer le journal anti-rejeu et ne pas
restaurer la rev1 revoquee. Renouveler proprement la campagne LAB, tester
la session WPF interactive, verifier ICMP/TCP et la revocation des donnees.

P0 : le service doit fournir au client des erreurs types et verifiees :
autorisation expiree, politique refusee, serveur ou hub indisponible,
conflit Always On ; ne jamais exposer des secrets ou de fausses sessions.

P1 : implementer le contrat AllowedProtocols de hub au niveau serveur :
terminaisons/protocoles et droits par machine, administration Web,
profils et observations specifiques aux transports. Ne pas creer un
nouveau hub par protocole.

P1 : creation d'adaptateur depuis WPF seulement via un workflow admin
authentifie et signe : requete, approbation, revision monotone,
provisionnement NDIS/Wintun, controle PnP et observations. La
configuration actuelle interdit manage_adapters ; ne pas contourner
ce refus par une installation arbitraire locale.

P1 : nouveau MSI integre uniquement apres tests natifs de bout en bout.
## Extension moteur et console (meme branche)

Le moteur Rust fournit une nouvelle lecture authentifiee et bornée
GET /internal/v1/hub-protocols?organization=... . Elle s'appuie sur la
politique appliquee, son empreinte verifiee et les ProviderGrants signes,
pas sur le catalogue des moteurs. Les identites revoquees sont exclues
et une politique expiree, absente ou incoherente est refusee.

Reponse : organisation, revision et SHA-256 de politique, liste des hubs
avec authorizedProtocols et runtimeVerified=false. Ce dernier champ
distingue expressement l'autorisation signee d'une preuve de disponibilite
ou de trafic. Chaque autorisation porte deja sa propre organisation,
son hub, son port, son identite et son fournisseur.

La Control API expose GET /api/v1/engine/hub-protocols uniquement au
role admin : verification du jeton moteur, port loopback, schematique
bornee, revision canonique, empreinte et organisation strictes. Reponse
503 si le moteur ou la politique ne peut pas etre verifie.

La console Web affiche cette lecture sur la page Hubs, avec un bouton
Actualiser reel. Le resultat indisponible est affiche comme indisponible,
jamais comme une liste inventee.

Dans la page Clients -> Adaptateurs, les outils existants de creation
de carte L2/L3, d'ajout de profils et de publication sont desormais
visibles immediatement pour un administrateur avec canConfigure.
L'editeur charge le brouillon de la configuration centrale connue :
l'action finale demeure publication -> ordre applique -> observation
effective et la revision doit rester monotone.

## Verification du code de cette extension

- Rust kvp-server : cargo check --offline PASS (avec GCC WinLibs du poste).
- Rust kvp-server --lib : 25 tests PASS, dont 401/403/503
  pour le nouveau point de lecture.
- Control API Release : compilation PASS, zero avertissement/erreur.
- Console Web : npm ci --offline puis tsc + vite build PASS.
- Console Web : 61/61 tests PASS.
- WPF : compilation Release PASS et tests de selection par hub PASS
  (realises sur la premiere partie de cette branche).

Il s'agit de validations de code. Aucune API/console/agent de ce
correctif n'est deployee sur les VM Speed8 ; aucun nouveau MSI RC1
n'est produit. Aucun droit signe et aucune revocation n'ont ete modifies.

## Obstacles produit restants

- Les autorisations provider du moteur Rust ont actuellement les types
  quic, wireguard, ikev2, openvpn, sstp. Le L2TP/IPsec Windows RAS est
  sur un contrat distinct : son rattachement a la meme politique hub
  n'est pas encore implemente ici, et aucune permission ne doit etre
  deduite par approximation.
- Ajouter/modifier AllowedProtocols depuis la console exige une vraie
  intention de politique, signature Ed25519 separee, application
  monotone et confirmation du moteur. La nouvelle API est seulement
  une LECTURE de la politique existante : pas une commande de publication.
- L'action de creation d'adaptateur deja presente dans la console doit
  encore etre qualifiee sur une nouvelle configuration signee et
  appliquee nativement. Un simple bouton WPF ne doit pas installer
  une carte lorsque manage_adapters=false.
- La campagne Speed8 de reference a expire et le droit data a ete
  revoque. Le retour a Connected exige nouvelle autorisation LAB,
  politique de revision plus elevee explicitement signee et moteur Rust
  redemarre. Ne pas effacer l'anti-rejeu ni contourner la revocation.
- La recette WPF visible, les deconnexions et les reprises reseau
  doivent etre confirmees sur les binaires integres, puis un MSI
  client unique pourra etre qualifie.