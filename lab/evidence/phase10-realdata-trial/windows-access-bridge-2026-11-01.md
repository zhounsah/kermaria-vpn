# Phase 10 - coherence Windows agent et miniport Ethernet access LAB_ONLY

## Ecart confirme
- Le pilote C/NDIS refuse les RX >1514 octets hors FCS et les TPID VLAN 0x8100/0x88A8.
- Avant correction, DriverProtocolLab.MaximumFrame et la passerelle .NET acceptaient encore 1518 octets, creant un refus tardif au noyau.
- Le format KVK1 est inchange et conserve son plafond de codec a 1518 ; la politique d acces Ethernet est maintenant distincte a 1514.
- Le helper IsUntaggedAccessFrame valide la longueur et les TPID avant toute remise a la pompe ou a RX_PUSH ; TX_PULL valide la longueur avant de construire un span.

## Changement controle
- DriverProtocolLab.cs : MaximumAccessFrame=1514 et IsUntaggedAccessFrame.
- DriverFrameEndpointLab.cs : buffer TX 1514, checks TX/RX et refus des VLAN avant IOCTL.
- FrameBridgeLab.cs : refus des trames hors politique avant transport ou miniport.
- Tests .NET : limites 1514/1515/1518, 802.1Q, 802.1ad, rejet sans IOCTL, transfert bidirectionnel en modele.
- Test Program.cs : option --phase10-access pour executer les trois tests sans le test pipe SCM general.

## Resultats reels
- dotnet restore du projet de tests : code 0.
- dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj --configuration Release --no-restore -- --phase10-access : code 0, trois tests OK.
- dotnet restore windows/client/Kermaria.Agent/Kermaria.Agent.csproj : code 0 ; dotnet build --configuration Release --no-restore : code 0, 0 avertissement, 0 erreur.
- La suite .NET generale a ete lancee : echec sur UnauthorizedAccessException de pipe nomme (Program.cs:123) avant les tests de trames. Cause exacte non etablie. Ce n est PAS un resultat positif de la suite complete.
- Premiere execution ciblee : taille 1515 rejetee trop tard (ArgumentOutOfRangeException), corrigee puis tests cibles code 0.
- scripts/Test-DataTrialBuildEvidence.ps1 : garde de preuve en lecture seule, resultat JSON et code 2 attendu si DATA_TRIAL du commit exact manque.
- Controle actuel : source pilote 84a45f4, WDK standard/candidat OK, un manifeste DATA_TRIAL ancien (9d45ebf), zero manifeste DATA_TRIAL courant.
- Dans la VM EWDK, politique PowerShell effective Restricted, toutes les scopes a Undefined ; cela ne suffit pas a expliquer le blocage de compilation CMD.

## Limites et gates restants
- Aucun nouveau build WDK requis par ces modifications C# seules ; dernier build pilote 84a45f4 reste le referentiel.
- Aucune signature, installation, nouvelle VM, creation de switch, activation du lien ou trame Windows NDIS.
- DATA_TRIAL courant non compile et cycle Pause/Halt TX/RX non qualifie en Windows. Ne pas forcer execution, signature ou installation sans autorisation normale.
- Phase 10 non terminee : deux clients isoles, serveur QUIC, ARP et ping bidirectionnel restent non demontres.
