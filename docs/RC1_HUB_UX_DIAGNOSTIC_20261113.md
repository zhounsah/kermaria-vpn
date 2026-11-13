# Kermaria VPN — Modèle global des protocoles et hub unique

13 novembre 2026 — correction du cahier des charges du client.

## Architecture demandée (fait autorité)

Un hub n'a PAS de champ AllowedProtocols, d'option « activer QUIC » ou
d'autorisation WireGuard/IKEv2/L2TP spécifique. Les protocoles sont des
capacités GLOBALES du produit, prises en charge par TOUS les hubs.
La liste des moteurs réellement installés, opérationnels et exposés par
les passerelles demeure une donnée distincte de cette règle de produit.

Un utilisateur/client choisit UN protocole par connexion, par exemple
Kermaria QUIC OU WireGuard OU IKEv2. Jamais deux protocoles superposés
pour la même session. Deux clients peuvent utiliser simultanément des
protocoles différents sur le MÊME hub.

Un hub définit organisation, ports, réseau virtuel, ACL, routage et sessions.
L'identité, la permission de rejoindre ce hub, le profil local et les
contrôles de la session restent obligatoires. Une authentification liée à
un tuple organisation/hub/port/identité ne signifie PAS qu'un hub peut
désactiver tel ou tel protocole.

La différence de comportement L2/L3 et les passerelles de protocoles
standard doivent être explicitement implémentées ; ne pas prétendre
que le seul catalogue global les fait fonctionner.

## Erreur antérieure et correction de code

Les commits historiques bc69539f et 4a5ff57d avaient introduit, à tort,
un filtre des protocoles par profils affectés au hub et une API
« hub-protocols » qui exposait des droits de fournisseur par hub.
Ces éléments ne reflétaient pas la demande et sont SUPPRIMÉS dans la
branche de rectification. Ne plus recommander d'assistant
AllowedProtocols par hub. Les ProviderGrants signés demeurent des
droits de connexion ciblés, pas un menu d'activation de protocoles du hub.

WPF : sélection du hub de destination, puis choix dans le catalogue
GLOBAL commun à tous les hubs. Changer de hub ne modifie pas le
protocole choisi. Pour établir UNE connexion, un profil client
correspondant au protocole et au hub doit être provisionné, ainsi que
les droits et la disponibilité du moteur. Un profil absent interdit la
connexion du client concerné, mais pas le protocole au niveau du hub.

Console Web : abandon des endpoints « hub-protocols » et de leur
interprétation trompeuse ; la section Hubs explique le choix global.
L'éditeur existant de cartes L2/L3 demeure plus accessible aux
administrateurs, sans contourner la publication, l'application et
l'observation centrale de la configuration.

## Constats antérieurs du LAB Speed8, inchangés

Lecture effectuée le 13 novembre 2026 :
- Le client possédait Kermaria Speed8 L3, déconnecté.
- Desired/applied révision 3, un adaptateur et un profil.
- Autorisation LAB expirée à 07:49:58 heure de Paris.
- Le moteur Rust QUIC avait été arrêté par la restauration du banc.
- Droit use_vpn=true mais manage_adapters=false sur ce poste.
- Les éventuelles révocations persistantes doivent être respectées.
Cela explique l'indisponibilité de la connexion ; aucun de ces
constats ne définit une liste de protocoles par hub.

## Validation et prochaines dépendances

Vérifier compilation WPF et tests : protocole global inchangé lors
du changement de hub, un protocole par requête Connect, profil propre
au hub et à l'organisation, refus de profil manquant ou étranger.

Distinguer les tests locaux d'une preuve native de connexion :
- Relancer une campagne Speed8 autorisée, avec nouvelle politique
  signée et non révoquée, sans effacer le journal anti-rejeu.
- Valider les véritables clics WPF et le trafic vers Rust.
- Raccorder les moteurs standards et leur disponibilité globale
  au service Windows et au moteur/gateway, sans modifier les hubs.
- Tester les créations de cartes administrées sur Windows et produire
  une version MSI intégrée à partir d'un commit précis.

Les VM, leurs autorisations et la production HOME.BZH ne sont
pas modifiées par cette rectification.