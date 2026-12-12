# Observation TLS et TAP DHCP du 12 décembre 2026

Le service de tunnel transmettait son observateur de session à Wintun, puis le perdait au passage vers le TAP. La connexion Ethernet directe fixait son organisation après admission sans alimenter la session. Ces parcours pouvaient donc durablement répondre Unverified à SessionStatus.

Le service publie désormais l’instantané IPv4 contrôlé par le propriétaire du bail TAP après journalisation, vérification de la même génération de session, de la MAC, de l’interface et de l’admission. Le compteur TxBytes additionne la longueur des trames dont l’écriture TLS a réussi, RxBytes celle des trames complètes lues sur ce transport. Les deux sens doivent être observés avant publication. Le champ EvidenceScope vaut TAP_DHCP_TLS_FRAME_IO. Le renouvellement des observations reprend le contrôle DHCP périodique existant. Les parcours Wintun sans grant réseau publient eux aussi la révision et l’échéance de l’admission lorsqu’elles sont représentables par le contrat IPC.

Les compteurs incluent le trafic auxiliaire et n’attestent aucune arrivée sur le LAN distant. Une adresse TAP statique, une admission seule ou un bail sans échange bidirectionnel ne produisent pas cette preuve DHCP. Un bail divergent ferme l’attribution et OFF retire l’observation. Les routes et DNS observés ne deviennent pas des droits signés.

## Essais locaux

RDC-07, .NET SDK 10.0.405. Témoin initial en échec avant le correctif, une observation directe pouvait être fournie avant fixation de l’organisation. Le transport et le backend DHCP sont des doubles en mémoire. Le code de pont tourne avec une trame de 60 octets en sortie et une de 128 octets en entrée. L’état vérifie compteur, génération, GUID, adresse, DNS, préfixes, échéance et révision, puis le retrait de l’observation après clôture. Les autres scénarios couvrent la perte physique, les refus d’authentification, les erreurs de nettoyage, les horloges DHCP, la reprise et la révocation pendant l’activation.

Les commandes suivantes passent sur les sources du lot, depuis la racine.

- `dotnet run --project windows/client/Kermaria.Agent.Tests/PasswordReconnectTraceTests.csproj -c Release`
- `dotnet run --project windows/client/Kermaria.Agent.Tests/TapDhcpLeaseTests.csproj -c Release`
- `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationTests.csproj -c Release`

La recette installée doit relever SessionStatus dans le contexte du propriétaire avant ON, après attribution et durant les transferts, puis après OFF et révocation. Corréler les deltas TxBytes/RxBytes à l’interface et à l’AttemptId constants, avec les compteurs du moteur et les octets reçus au pair. Un nouveau AttemptId est attendu après reconnexion.

## Isolation des tests

Les projets autonomes de ce répertoire se nomment tous Kermaria.Agent.Tests dans le manifeste .NET pour recevoir les accès internes du moteur. Lors du rejeu incrémental, la commande de reconnexion a produit les sorties de la suite DHCP qui avait réécrit le même exécutable. Les sorties et objets intermédiaires des suites autonomes sont maintenant isolés par projet. Le jeu principal exclut les deux autres points d’entrée L3.

Rejeu en Release avec les avertissements bloquants sur SDK 10.0.405. Les cinq DLL observées ont des SHA-256 distincts. Les sorties de PasswordReconnectTraceTests, L3QualificationTests, L3QualificationRouting, TapDhcpLeaseTests et Kermaria.Agent.Tests avec `--commercial-profile-import` sont celles de leurs propres scénarios. Après les quatre autres constructions, le retour à PasswordReconnectTraceTests avec `--no-build` produit le contrôle des compteurs TAP et de l’attribution. Le code de sortie seul n’aurait pas révélé l’erreur.

## Complément pour les adresses statiques

Le service peut également observer une session TAP statique après des E/S bidirectionnelles. Il exige l’interface et la MAC attendues, une seule adresse IPv4 manuelle utilisable, un lien actif et la relecture des routes et DNS de l’interface. Le périmètre est TAP_STATIC_TLS_FRAME_IO. La résolution d’une adresse ambiguë, DHCP ou APIPA échoue en fixture. La capture native des observations sur une carte statique reste à vérifier. Le point d’entrée historique de NativeG1G2 conserve sa signature et ne lance pas cette observation de service. `dotnet build lab/ssl-tls/NativeG1G2/NativeG1G2.csproj -c Release -warnaserror` passe.
