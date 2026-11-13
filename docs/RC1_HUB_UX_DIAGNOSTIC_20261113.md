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