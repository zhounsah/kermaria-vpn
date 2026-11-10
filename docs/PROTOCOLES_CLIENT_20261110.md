# Choix de protocole client — 10 novembre 2026

> **Mise à jour de la campagne native :** les moteurs Windows RAS et WireGuardNT sont maintenant implémentés et compilés dans `Kermaria.NativeVpn`, avec intégration dans le service. WireGuard a réussi les deux cycles réels Windows Server 2025 ↔ Linux (trafic dans les deux sens, fermeture normale et révocation). Les trois protocoles passent le banc Linux ; la qualification Windows IKEv2/L2TP reste en cours. Les paragraphes suivants décrivent la première livraison `c4af5bcd` et ses limites historiques, pas l’état courant complet. Voir `ETAT_IMPLEMENTATION.md` et `lab/evidence/native-protocols-20261110/`.


**Livraison partielle : sélection et contrôles compilés/testés localement ; moteurs natifs IKEv2, L2TP/IPsec et WireGuard non raccordés. Aucun tunnel de ces trois protocoles validé.**

Branche `feat/client-protocols-20261110`, issue du commit `4d555087` de l’intégration récente du client actif et des listeners. Le dépôt principal, les autres worktrees, les installations clientes et HOME.BZH ne sont pas modifiés par ce lot. Aucune installation, identité, route, règle DNS, passerelle, écoute réseau ou configuration RRAS/WireGuard créée.

## État constaté dans les sources

| Protocole | Existant à la base de cette branche | Livré ici | Fonctionnement natif des nouvelles sources |
|---|---|---|---|
| Kermaria QUIC/TLS | Session active, admission, Wintun, secours TLS/TCP | Choix explicite `kermaria`, profils historiques conservés | Non retesté sur réseau dans ce lot |
| IKEv2 | `crates/kvp-ikev2-readonly` : décision consultative `Candidate`, aucune activation RRAS | Choix `ikev2`, liaison profil/demande, refus `unsupported_protocol` | Non développé dans le client actif, non testé |
| L2TP/IPsec | Aucun fournisseur dans le client actif | Choix `l2tp_ipsec`, exclusion de L2TP en clair et du choix automatique | Moteur non développé, non testé |
| WireGuard | `crates/kvp-wireguard` : droits, observations et essais Linux LAB ; autorité Windows/admission produit incomplètes | Choix `wireguard`, liaison profil/demande, refus `unsupported_protocol` | Non raccordé dans le client actif, non testé |

L’affichage des trois choix indisponibles ne réalise pas leur protocole réseau. Les bibliothèques RAS de `Kermaria.Sstp` concernent SSTP et conservent leurs limites propres : elles ne sont pas une preuve IKEv2/L2TP.

## Comportement du client et du service

Le client actif WPF `Kermaria.L3Active.Client` affiche un choix de protocole, puis uniquement les profils de ce protocole retournés par le service authentifié. Changer de protocole efface la sélection de profil. Le bouton Connecter exige un profil correspondant et un moteur implémenté ; les trois protocoles natifs sont explicitement indisponibles. Le catalogue de l’ancien client WPF indicatif inclut également L2TP/IPsec, sans nouveau bouton de connexion.

`L3ActiveProfile.Protocol` utilise les identifiants exacts `kermaria`, `ikev2`, `l2tp_ipsec`, `wireguard`. Un ancien profil sans ce champ reste `kermaria`. Les champs historiques du profil actif restent ceux du moteur Kermaria : **ce lot ne fournit pas encore de schéma de provisionnement des identités/configurations natives** ; ne pas remplir des champs factices pour tenter une activation.

La requête Connect accepte un champ optionnel `Protocol`. Le superviseur transmet ce champ sans le modifier, avec son nouveau défi IPC. Le service compare la demande au profil machine :

- protocole inconnu ou profil retiré : `invalid_protocol` ;
- demande différente du profil : `protocol_mismatch` ;
- protocole natif connu mais moteur absent : `unsupported_protocol` ;
- seule une demande Kermaria correspondant au profil peut atteindre le moteur existant et ses contrôles d’admission.

L’omission du champ signifie uniquement la demande Kermaria historique. Un ancien client ne peut donc pas activer un futur profil natif par défaut. Un nouveau client conserve la requête historique lorsqu’un ancien service ne fournit pas de catalogue. Les champs inconnus, doublons JSON, protocole null explicite et paramètres de connexion sur Status/Disconnect sont refusés.

Le point d’entrée session et la validation de politique refusent aussi les moteurs absents, y compris pour un démarrage automatique. Le hash du profil inclut le protocole ; une décision portant sur un autre protocole n’autorise pas la session. Les refus de protocole sont non réessayables ; aucun secours entre IKEv2, L2TP/IPsec, WireGuard et Kermaria n’existe. Le secours de connectivité QUIC vers TLS reste interne au protocole Kermaria.

Le catalogue est une déclaration de la version compilée, pas une observation d’une passerelle ni une autorisation. Le transport observé reste séparé ; seuls `quic_udp`/`tls_tcp` sont acceptés comme transports actifs dans cette version. Les décisions de sélection sont auditées avec le protocole demandé, sans secret.

## Raccordements nécessaires pour terminer la demande

Les choix techniques suivants constituent le plan proposé ; aucun déploiement ni remplacement de services n’est accepté implicitement.

1. **IKEv2 :** client Windows RAS et passerelle RRAS de laboratoire, identité par certificat/EAP approuvée, validation serveur et révocation, projection IP et interface exactes. Raccorder la session RAS à l’identité, l’organisation, la révision et aux droits L3 signés existants avant d’autoriser le trafic. Ne pas réutiliser l’admission KVP3 comme si IKEv2 la transportait.
2. **WireGuard :** moteur Windows officiel via le service embarquable ou WireGuardNT ; provenance et permissions des binaires, clés protégées par machine, association signée clé publique/identité/organisation, `AllowedIPs` issus des seuls droits autorisés. Prouver possession, poignée de main et trafic effectif ; la présence d’un pair ou un service Running ne suffit pas. Raccorder création, supervision, révocation et nettoyage des ressources exactes.
3. **L2TP/IPsec :** fournisseur RAS/RRAS explicite, IPsec obligatoire et vérifié, méthode d’identité à définir pour la passerelle de laboratoire. Aucune clé partagée dans les profils utilisateur, arguments, Git ou journaux. Microsoft désactive L2TP par défaut sur les nouvelles installations RRAS Windows Server 2025 ; une activation ne doit concerner que la passerelle de laboratoire identifiée et posséder son retour arrière. Ne pas réduire la sécurité pour faire passer une connexion.

Ces trois chemins sont des accès IP/L3 pour ce raccordement. Le nom L2TP ne constitue pas une extension Ethernet transparente du hub Kermaria : aucun bridge physique ni accès implicite à un VLAN n’est autorisé. Aucun shell arbitraire ni script reçu du client ne doit être utilisé pour piloter ces moteurs.

## Recette décisive à préparer sur cibles identifiées

Il manque dans la mission les noms/identifiants des passerelles et VM isolées à utiliser, ainsi que leurs profils d’identité natifs autorisés. La cible générale Windows Server 2025 ne prouve pas la présence de RRAS, la PKI, l’ouverture UDP/NAT, ni un moteur WireGuard installé. Ne pas déduire ces capacités d’un inventaire ou des preuves d’un autre tunnel.

Pour **chacun** des trois protocoles :

1. Relever les cibles, versions, réseau isolé, identités et état initial ; préparer un retour arrière limité aux ressources de la recette.
2. Choisir le protocole dans le client, recevoir une autorisation exacte côté serveur, puis vérifier le protocole réellement négocié et l’interface possédée.
3. Échanger des paquets réels dans les deux sens avec routes forcées et compteurs/capture de la bonne interface ; prouver qu’aucun autre chemin réseau ne satisfait le test.
4. Refuser une mauvaise identité, un certificat expiré/révoqué, un pair non autorisé, un accès interorganisation et une route hors droits ; aucune bascule vers un autre protocole après ces refus.
5. Tester coupure, changement de réseau, arrêt/redémarrage du service et concurrence de commandes ; reconnexion bornée si autorisée, aucun Connected sans preuve observée.
6. Déconnecter/révoquer, confirmer l’arrêt du trafic, puis vérifier les routes, DNS et ressources exactes après nettoyage. Une suppression incertaine doit rester signalée comme telle.

Une recette positive QUIC ne valide aucun de ces protocoles. Les essais réseau restent à exécuter après développement des fournisseurs ; la seule désignation des VM ne lèvera pas les raccordements manquants.

## Validation locale de ce lot

Commandes exécutées depuis le worktree de la branche :

```powershell
dotnet build windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj -c Release --nologo -v minimal
dotnet build windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj -c Release --nologo -v minimal
dotnet run --project windows/client/Kermaria.L3Active.Client.Tests/Kermaria.L3Active.Client.Tests.csproj -c Release
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --protocol-selection
dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release --no-build
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --sprint12-7-provider-catalog
```

Résultats : build du client actif sans erreur ni avertissement ; tests locaux PASS pour les 16 combinaisons de sélection, transmission IPC, refus des inconnus/doublons/null, profils historiques, hash lié au protocole, boutons de connexion et catalogue déclaré ; régressions de l’agent PASS ; catalogue WPF indicatif rendu dans le banc de tests avec six libellés indisponibles. Le test des boutons vérifie la logique d’éligibilité, pas un clic dans la fenêtre active. Aucun essai visuel interactif de cette fenêtre, tunnel natif, compilation Rust/WDK, MSI ou déploiement effectué.

Le [journal de validation](../lab/evidence/client-protocols-20261110/validation.txt) contient les commandes, leurs sorties et les six codes de sortie `0`. Le [manifeste des sources](../lab/evidence/client-protocols-20261110/source-sha256.json) lie cette validation au contenu compilé.

Sources officielles consultées le 10 novembre 2026 : [configuration RRAS Microsoft](https://learn.microsoft.com/en-us/windows-server/remote/remote-access/get-started-install-ras-as-vpn), [intégration WireGuard](https://www.wireguard.com/embedding/), [service embarquable officiel Windows](https://github.com/WireGuard/wireguard-windows/blob/master/embeddable-dll-service/README.md).
