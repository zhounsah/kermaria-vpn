# Moteurs VPN Windows natifs — LAB_ONLY

La bibliothèque fournit de vrais appels Windows RAS pour IKEv2 et L2TP/IPsec, et l’API officielle WireGuardNT pour WireGuard. Elle ne réimplémente aucun chiffrement. Le service appelle ces moteurs depuis `NativeClientSession` ; le client WPF transmet uniquement un identifiant de profil et le protocole correspondant.

## Surface et autorité

- `WindowsRasEngine.StartAsync(RasConfiguration, INativeAuthorization, CancellationToken)` : profil PBK individuel protégé, identité/GUID/empreinte contrôlés, protocole exclusif, absence de reprise implicite et fermeture du handle possédé.
- `WindowsWireGuardManagedEngine.StartWithManagedNetworkAsync(WireGuardManagedConfiguration, INativeAuthorization, CancellationToken)` : DLL locale vérifiée et verrouillée, nouvelle carte détenue par son handle, adresse `/32`, routes privées explicites, état et poignée de main observés. Le callback réseau est interne au chemin qui détient la carte créée.
- `NativeGrantVerifier` : signature P-256/SHA-256, machine, SID, protocole, empreinte du profil, organisation/hub, réseaux exacts et échéance. Le service conserve les compteurs de révision/séquence avant activation et surveille l’expiration/révocation.

Le catalogue `native_lab` annonce la présence du code ; il ne constitue ni une autorisation ni une preuve de connexion. Le service vérifie le droit signé avant chaque opération sensible. Il publie connecté seulement après négociation native, identité d’interface, route vers le pair et sonde à charge aléatoire réussie. Aucun repli entre protocoles n’est autorisé.

## Configuration du service

Les documents `native-profiles.json` et `native-trust.json` sont provisionnés dans le répertoire machine protégé `KermariaVpnL3Active`. Ils portent une version de schéma, `mode=LAB_ONLY` et l’UUID SMBIOS de la machine. Chaque profil doit disposer de son `native-grant-<id>.json` signé, lié à l’utilisateur Windows qui demande la connexion. Le mode natif refuse les endpoints hors du réseau de banc `198.18.0.0/15`, les routes publiques/par défaut, les champs DNS non pris en charge et les identifiants ambigus.

Les clés WireGuard et mots de passe PPP utilisent DPAPI Machine avec une entropie liée au profil ; seuls leurs chemins sont stockés dans les profils. Le service ouvre des fichiers locaux avec propriétaires/ACL contrôlés. Les clés et mots de passe ne sont ni arguments de processus ni valeurs de journal. Les copies temporaires sont effacées.

IKEv2 utilise un certificat machine. L2TP utilise une authentification IPsec par certificats et MS-CHAPv2 pour PPP dans ce premier profil de laboratoire. Les algorithmes, SA entrante/sortante et certificat de passerelle sont observés ; une simple session PPP ne suffit pas. Windows Server 2025 expose l’échange mutuel MS-CHAPv2 dans les champs d’authentification serveur : le lecteur accepte ce sens exact et refuse PAP, MS-CHAPv1, les combinaisons faibles ou l’absence de preuve.

## Particularités Windows vérifiées

Le lecteur RAS utilise un tampon borné pour les extensions de projection renvoyées par Server 2025 et ne décode que le préfixe connu du SDK. La file de notifications du thread capturé par RasDial reste active. La sonde attend la disponibilité initiale de la route ; elle n’émet jamais sur une autre interface. Les routes PPP sont enregistrées après normalisation par le noyau. À la fermeture, le service vérifie leur retrait avec l’interface RAS, sans suppression aveugle d’une ligne externe.

Le provisionneur PBK de laboratoire copie une entrée de campagne vers un chemin privé dont les ancêtres passent les contrôles, fixe la politique cryptographique, retire les reprises implicites par l’API Windows, puis calcule l’empreinte du fichier final. Il dépend du lanceur `Kermaria.NativeLab.exe` situé à côté du script. Il ne doit pas être utilisé comme provisionneur de production.

## Validation et limites

Les campagnes individuelles ont obtenu des échanges réels Windows Server 2025 ↔ passerelle Linux pour les trois protocoles, avec fermeture normale et révocation du droit. Les traces et l’état de la recette finale sont dans `lab/evidence/native-protocols-20261110/` et `docs/ETAT_IMPLEMENTATION.md`. Le lanceur de laboratoire appelle le même orchestrateur que le service ; il utilise une délégation P-256 de campagne locale, pas une API de distribution de droits de production.

La cible testée est Windows Server 2025 x64 avec une passerelle strongSwan/xl2tpd/WireGuard noyau isolée. Aucun serveur HOME.BZH, MSI, GPO, VLAN, NAT ou bridge de production n’a été modifié. Cette recette ne qualifie pas Windows 11, Secure Boot/HVCI, l’endurance, une panne de processus/service ni l’intégration serveur RRAS au moteur Rust Kermaria. Les protocoles natifs sont L3 ; aucun hub Ethernet transparent n’est revendiqué.

IPHelper ne fournit pas de suppression atomique conditionnée à une génération de route. Le chemin WireGuard refuse les changements observables et ferme sa carte créée, mais la course avec un administrateur recréant une route identique ne constitue pas une garantie résolue. Un nettoyage incertain reste en erreur/quarantaine ; aucun GO production n’est annoncé.
