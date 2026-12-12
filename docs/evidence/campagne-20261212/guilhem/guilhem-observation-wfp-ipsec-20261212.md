# Guilhem — observation des contextes IPsec Windows

Date : 2026-12-12 UTC. Base de campagne : `65610a53` ; suite aux commits `f4121818`, `6a587e54`, `542774b6`.

## Ce que les API documentent

- [`WSAQuerySocketSecurity`](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-wsaquerysocketsecurity) interroge la sécurité d'une socket UDP pour un pair, notamment après réception ; [`SOCKET_SECURITY_QUERY_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-socket_security_query_info) expose protocole et indicateurs sécurisé/chiffré, sans SPI ou ID de SA dans cette structure. Aucun résultat de cette API n'a été observé pour le socket Kermaria sur le banc.
- Les [métadonnées WFP d'une liste de paquets entrants](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/ns-fwpsk-fwps_packet_list_inbound_ipsec_information0_) indiquent notamment si IPsec a traité/vérifié le paquet ; la structure documentée ne contient pas de SPI ou d'ID de contexte. Elle est destinée au chemin de pilote WFP, pas à une attribution automatique dans `Socket.ReceiveAsync`.
- [`IPSEC_SA_CONTEXT1`](https://learn.microsoft.com/en-us/windows/win32/api/ipsectypes/ns-ipsectypes-ipsec_sa_context1) décrit une paire de SA et son contexte. [`IPSEC_SA_DETAILS1`](https://learn.microsoft.com/en-us/windows/win32/api/ipsectypes/ns-ipsectypes-ipsec_sa_details1) expose les caractéristiques de chaque sens ; [`IPSEC_V4_UDP_ENCAPSULATION0`](https://learn.microsoft.com/en-us/windows/win32/api/ipsectypes/ns-ipsectypes-ipsec_v4_udp_encapsulation0) expose les champs de ports NAT-T lorsque disponibles. C'est un inventaire de SA, pas une preuve de l'association d'un datagramme. Les ports de ce diagnostic sont les valeurs brutes UINT16 retournées ; leur ordre d'octets reste à confirmer sur le banc avant interprétation.

Ces pages ne démontrent pas qu'aucune autre API Windows ne puisse fournir le signal recherché. Leur consultation ne justifie ni un nouveau pilote, ni une modification de topologie ou de confiance.

## Tranche livrée

La sonde existante `Transport.NativeProbe --observe-l2tp-ipsec <local-ip> <peer-ip>` énumère en lecture BFE les contextes transport correspondant aux adresses exactes ou génériques, leurs ID, SPI, sélecteurs L2TP et champs NAT-T disponibles dans chaque sens. Elle ne retourne ni adresses, ni certificats, ni clés, ni paquets ; `PacketAssociationAvailable` vaut toujours `false`. Les adresses sont fournies explicitement au processus et doivent rester dans l'environnement privé de Maxwell. Les IDs, SPI et ports restent des métadonnées internes à conserver en privé.

Le chemin réel `ReadStrongSwanTransport` continue de refuser plusieurs contextes recouvrant le même couple d'adresses, même lorsque leurs SPI/ports diffèrent. Sa logique est extraite sans changement de décision et testée sur des fixtures exactes, ambiguës, génériques, incomplètes et avec SPI sortant erroné. Aucune valeur de l'inventaire ni des ports NAT-T n'est utilisée pour attribuer un paquet ou ouvrir l'admission. La capacité réelle reste de un.

## Contrôle ciblé pour Maxwell

Après intégration et déploiement par Maxwell d'un probe et de sa DLL Transport issus du même commit, exécuter localement le script `guilhem-observer-contextes-ipsec-20261212.ps1` avec chemins absolus, empreintes SHA-256 vérifiées et adresses explicites. Le script ne modifie aucun objet, n'enregistre aucun fichier et n'envoie aucun paquet ; il ne collecte pas VICI, PPP, contenu ou secrets. Si BFE refuse la lecture, conserver le code d'erreur et ne pas contourner le refus. Vérifier séparément l'identité du démon et les observations VICI autorisées ; les données du probe ne prouvent pas cette identité.

L'observation qui tranche ici est : avec deux SA admissibles sur le **même couple d'adresses**, compter les contextes, comparer leurs SPI et champs NAT-T dans les deux sens, puis corréler prudemment avec VICI et une capture de recette autorisée. Un port différent peut aider à comprendre la négociation mais ne démontre pas à quelle SA appartient le datagramme reçu par la socket. Pour autoriser deux baux, il faudra encore un signal effectivement rattaché à chaque entrée et sortie, avec preuve native des refus et de la restitution indépendante. La sonde, seule, ne fournit pas ce signal.

## Vérification

- `dotnet run --project windows/server/Kermaria.NativeGateway.Transport/Tests/Transport.Tests.csproj --artifacts-path .codex-build/guilhem-dotnet` : 396 contrôles synthétiques réussis.
- `dotnet build windows/server/Kermaria.NativeGateway.Transport/Probe/Transport.NativeProbe.csproj --artifacts-path .codex-build/guilhem-probe-dotnet` : réussite, 0 erreur, 0 avertissement.
- Aucun contexte IPsec du banc n'a été lu durant ce lot. Les fixtures ne constituent pas une observation native de NAT-T ni une recette de trafic.
- Essai de contrôle local, lecture seule et endpoints de boucle locale fictifs : le script a reçu `Win32Exception`, code natif `5` (`ERROR_ACCESS_DENIED`) à l'ouverture BFE ; aucune liste de SA n'a été obtenue. Aucune élévation ni voie alternative n'a été tentée.
