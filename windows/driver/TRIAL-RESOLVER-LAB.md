# Kermaria VPN - resolution DATA_TRIAL strictement isolee

- Le build standard et le build candidat `KvpLabDataCandidate=true` conservent le refus permanent du resolver.
- La troisieme variante exige DEUX options explicites : `/p:KvpLabDataCandidate=true /p:KvpLabRealDataTrial=true`.
- Les chemins d objets, SYS et PDB sont separes sous `LAB_ONLY_DATA_TRIAL`. Le nom de pilote devient `KermariaVpnLabDataTrial`.
- Le resolver ne renvoie une vue que si le demandeur noyau possede deja une reference de rundown sur l instance et si instance, identite, MAC, session publiee, phase ACTIVE non drainante, claim et etat Pause sont coherents.
- Les vues ne prolongent pas la duree de vie. Chacun des appelants doit conserver sa reference jusqu a la fin de son operation et rev├®rifier Pause au point de consommation.
- Le banc `trial_adapter_resolver_test.sh` simule ses decisions, sans garantie NDIS ou de concurrence noyau.
- Une ouverture de ce resolver ne prouve PAS une indication RX ou un envoi TCP/ARP Windows : le lien ne passe pas Up et aucun serveur de recette Windows A/B ne tourne.
- Ne pas signer ni installer DATA_TRIAL tant que le teardown RX et la reentrance NDIS ne sont pas qualifies sur VM jetable.
- Toute future recette reelle reste limitee a `KVP-P10-NDIS-TEST-01` avec checkpoint, et jamais a SRV-24/25, RDC-07 ni aux VLAN HOME.BZH.
