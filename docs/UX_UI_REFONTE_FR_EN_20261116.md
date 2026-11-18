# Refondre Kermaria VPN
Date : 16 novembre 2026.
Statut : cadrage UX/UI, aucune modification du produit d├®ploy├®.

## D├®cisions retenues
- Fran├ºais par d├®faut et anglais en option. Pas d'autod├®tection obligatoire. Choix m├®moris├® localement (cl├® d├®di├®e sans secret), changement sans perte d'un formulaire.
- Traduire toute la console : navigation, aide, formulaires, erreurs, confirmations, tableaux, dates, ARIA, ├®tats techniques et services.
- Interface exploitable sans conna├«tre les structures JSON ni le vocabulaire interne du moteur.
- Ne jamais cr├®er des organisations, hubs, tunnels, routes, ports, ACL, certificats ni autorisations implicitement.
- Distinguer en permanence la CONFIGURATION enregistr├®e de l'ETAT OPERATIONNEL observ├®.

## Diagnostic dans le d├®p├┤t
- server/web/src/CommercialApp.tsx : console commerciale actuelle, libell├®s fran├ºais cod├®s en dur, sans langue partag├®e.
- server/web/src/ServerManager.tsx : hubs, connexions entrantes et r├®glages regroup├®s en une seule longue page ; textes parfois trop techniques.
- server/web/src/ConfigurationEditor.tsx : organisation par sch├®ma interne, peu adapt├®e aux op├®rations quotidiennes.
- server/web/src/App.tsx : poss├¿de d├®j├á un dictionnaire fran├ºais/anglais, mais il est distinct de la console commerciale.
- HubAccessManager.tsx, SecurityCenter.tsx et styles.css seront ├á adapter.

## Navigation propos├®e
1. Vue d'ensemble : ├®tat clair, configuration, fonctionnement r├®ellement v├®rifi├®, action recommand├®e.
2. R├®seaux VPN : hubs L2/L3, organisations, ponts r├®seau, routes applicables.
3. Acc├¿s et utilisateurs : utilisateurs, groupes, identit├®s et r├¿gles d'acc├¿s.
4. Connexions : sessions r├®ellement observ├®es, historique et diagnostic si disponibles.
5. Connexions entrantes : transports et ports d'├®coute, ├®tat configur├® / ├®tat r├®el.
6. S├®curit├® : certificats, fournisseurs PKI, r├®vocation et ancrages de confiance.
7. Diagnostic et journaux : contr├┤les, alertes, ├®v├®nements.
8. Param├¿tres : langue, administration, modules et fonctions avanc├®es.

## En-t├¬te d'accueil attendu
┬½ Votre serveur VPN ┬╗ : configuration enregistr├®e (avec r├®vision).
┬½ Le serveur re├ºoit-il r├®ellement des connexions ? ┬╗ : Oui / Non constat├® / ├ëtat non v├®rifiable.
┬½ Il vous reste ├á faire ┬╗ : uniquement les ├®tapes manquantes justifi├®es par le sch├®ma et la t├®l├®m├®trie disponibles.
Pas de compteur de ┬½ 0 sessions ┬╗ si l'API ne sait pas les mesurer. Pas de ┬½ VPN op├®rationnel ┬╗ fond├® uniquement sur un service Windows Running.
Un compteur de ┬½ 0 pool IP ┬╗ n'est pas un blocage g├®n├®ral : un hub Ethernet L2 pont├® peut utiliser le DHCP du r├®seau local.

## Assistant de premi├¿re configuration (facultatif)
Chaque ├®tape comporte ┬½ ├Ç quoi ├ºa sert ? ┬╗, ┬½ Ce que vous allez modifier ┬╗, ┬½ Aide ┬╗, ┬½ Retour ┬╗ et ┬½ Continuer ┬╗.
1. Cr├®er une organisation, seulement si n├®cessaire.
2. Cr├®er un r├®seau VPN (hub) : L2 pour transporter Ethernet, L3 pour transf├®rer des paquets IP. Montrer diff├®rences et limites.
3. Relier ce r├®seau : pont local L2 ou routage L3 seulement si la fonction est effectivement disponible.
4. Configurer une connexion entrante s├®curis├®e : protocole TLS 1.3 / TCP, adresse et port choisis par l'admin, certificats, puis diagnostic s├®par├® de l'├®coute.
5. D├®finir l'acc├¿s (authentification, identit├®, ACL) ; proposer test r├®el de bout en bout seulement si disponible.

Texte d'├®tat exemplaire :
┬½ Aucune connexion entrante n'est configur├®e. Les clients VPN ne disposent pas encore d'un port et d'un protocole d├®clar├®s. ┬╗ [Configurer les connexions entrantes].
Ne pas dire que l'├®tape 4 est termin├®e tant qu'un listener n'a pas ├®t├® effectivement valid├®. Si l'API ne permet pas cette v├®rification, afficher ┬½ Configuration enregistr├®e ; ├®coute non v├®rifiable ┬╗.

## Glossaire FR / EN et aide
Organisation / Organization : espace d'administration.
R├®seau VPN (hub) / VPN network (hub) : r├®seau logique aux acc├¿s isolables.
Mode Ethernet (L2) / Ethernet mode (L2) : transporte les trames, notamment pour un pont.
Mode IP (L3) / IP mode (L3) : transporte les paquets rout├®s.
Connexions entrantes / Incoming connections : protocole et port d'entr├®e des clients.
Pont r├®seau local / Local bridge : rattache le hub L2 ├á une interface r├®seau.
R├¿gles d'acc├¿s / Access rules : autorise ou refuse des ├®changes.
Certificats de confiance / Trusted certificates : autorit├®s ou certificats approuv├®s.
Configuration enregistr├®e / Saved configuration : param├¿tres persist├®s, sans preuve de trafic.
├ëtat non v├®rifiable / Status unavailable : absence de t├®l├®m├®trie, pas preuve d'arr├¬t.

Remplacer ┬½ organisation(s) ┬╗, ┬½ hub(s) ┬╗, ┬½ pools ┬╗, ┬½ couche ┬╗ et ┬½ param├¿tres avanc├®s ┬╗ seuls par pluriels corrects et phrases explicatives.
La gestion de la configuration JSON doit rester accessible ├á l'expert mais ne pas ├¬tre le point d'entr├®e habituel.

## Principes techniques
- Un module i18n commun pour les deux consoles (langues strictes fr / en), versionn├® et test├®, avec cl├®s explicites par domaine.
- Chargement initial en ┬½ fr ┬╗ si aucune pr├®f├®rence ou si la valeur m├®moris├®e est invalide ; mise ├á jour de documentElement.lang ; persistance non sensible.
- Etat ├®ditable ┬½ brouillon ┬╗, ├®tat ┬½ enregistr├® ┬╗ et ├®tat ┬½ observ├® en direct ┬╗ visuellement et s├®mantiquement distincts.
- Ne pas masquer une API manquante avec un ├®tat invent├® ; pr├®senter ┬½ Indisponible dans cette version ┬╗ avec explication.
- Sauvegarde explicite, motif d'audit, contr├┤le de r├®vision, confirmations et retours d'erreur conserv├®s.
- Pages de gestion d├®di├®es et fil d'Ariane ; modales r├®serv├®es aux confirmations et r├®glages avanc├®s.
- Responsive, navigation clavier, focus visible, contrastes, labels, tooltips et messages accessibles.
- Aucun transport r├®seau, GPO, service Windows, configuration de production SoftEther ni poste client modifi├® par la refonte UX.

## Lots de r├®alisation
UI-01 : i18n partag├®, s├®lecteur de langue, shell et navigation.
UI-02 : vue d'ensemble guid├®e et explications / aide.
UI-03 : refonte des pages hubs, utilisateurs, transports, certificats, droits, ├®diteur JSON.
UI-04 : recette FR/EN, accessibilit├®, tests et build.

## D├®finition de termin├®
- En installation vierge, affichage fran├ºais et z├®ro cr├®ation m├®tier implicite.
- Anglais accessible et m├®moris├® ; aucune cha├«ne fran├ºaise r├®siduelle dans une vue traduite.
- Tous les ├®crans expliquent leur but et orientent vers l'action pertinente.
- Aucune confusion entre r├®vision enregistr├®e, capacit├® d├®clar├®e et mesure op├®rationnelle.
- Aucune m├®trique fictive ni fonctionnalit├® non impl├®ment├®e annonc├®e comme pr├¬te.
- Les contr├┤les de r├®vision, l'audit, les droits et le brouillon ne r├®gressent pas.
- Tests de langue, vues vides / erreur, navigation clavier, mobile, build TypeScript/Vite et contr├┤le Git passants.
- Livraison sous release seulement apr├¿s validation, sans modifier SRV-24 ni SRV-25 pendant ce cadrage.
