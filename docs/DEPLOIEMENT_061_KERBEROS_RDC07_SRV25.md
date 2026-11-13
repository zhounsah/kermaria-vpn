# Kermaria VPN 0.6.1 déployé — RDC-07 et Kerberos SRV-25

Résultat du 9 novembre 2026 : **déployé et connecté**, avec un seul essai de connexion utilisateur de **19:05:55 à 19:06:17, heure de Paris**. Il ne s'agit plus du seul résultat de laboratoire de l'architecture à cinq services.

## Installation réelle

RDC-07, UUID `34410903-C889-9440-AC10-CD1F0112FE1E`, possède une seule entrée **Kermaria VPN 0.6.1**, dans `C:\Program Files\Kermaria VPN`. Le MSI a rendu **0**. Empreinte du paquet déjà validé en VM : `9541606EDBBB78E3FB8EDA11ACB275B185706C2F36282ABFFD755B09D675A5D5`. Sources du client : `880761c4`.

| Service | État réel à la clôture |
|---|---|
| KermariaVpnService | Running, automatique, IPC joignable |
| KermariaVpnTunnel | Running, automatique, IPC joignable |
| KermariaVpnPolicy | Running, automatique, IPC joignable |
| KermariaVpnTrayManager | Running, automatique, IPC joignable |
| KermariaVpnUpdater | Stopped, manuel |

Les anciens noms de services du client ont été remplacés par le MSI. Le profil, l'identité AD CS et les états protégés ont été conservés ; aucun journal anti-rejeu n'a été remis à zéro. Le profil unique rdc-07 utilise désormais `WindowsAuthenticationEndpoint` vers `https://KERMARIA-SRV-25.home.bzh:5090/api/v1/client/windows-network-grant?clientId=rdc-07`. Le nom de produit, la fenêtre et le raccourci restent Kermaria VPN. L'application a été ouverte dans la session utilisateur 1.

Sur SRV-25, UUID `B3DFA8ED-61F4-4C32-8580-FD1A54E94CE7`, l'API 0.6.1 signée est active dans `C:\Program Files\KermariaVPN\Kerberos-061-20261109\api`, sous le service existant KermariaVpnControlApiCandidate. Les assets de console existants sont conservés. Les services QUIC, passerelle et miroir CRL sont Running. Le certificat HTTPS 5090 est émis par AD CS ; aucune clé privée n'a été déplacée ou exportée.

L'association RDC-07 autorise explicitement le SID utilisateur `S-1-5-21-1222060433-3777737910-2902868549-1119` (HOME\zhounsah). Le groupe d'ordinateurs, les empreintes de certificats et les profils d'accès existants restent vérifiés. Ces valeurs sont des données de configuration protégées. L'API exige Kerberos pour ce parcours et refuse le chemin de droits clients reposant sur le seul certificat. L'identité machine propre à la passerelle est conservée. Aucun SPN, groupe AD, modèle AD CS, GPO, VLAN ou pare-feu n'a été modifié.

## Un seul essai de connexion

Le script `ops/production/Test-Rdc07-Kerberos061.ps1` a exécuté exactement **une commande Connect**, depuis la session locale HOME\zhounsah **non élevée**. La commande a traversé le superviseur puis le tunnel, qui a utilisé l'identité de l'appelant pour obtenir les droits HTTPS.

Le résultat natif établit :

- version client 0.6.1, méthode configurée Kerberos ;
- état Connected, adresse Wintun **10.244.25.1**, DNS **192.168.100.217, .218 et .219** ;
- connexion TCP vers **192.168.100.217:445**, avec source **10.244.25.1:64970** choisie par Windows, sans liaison explicite du socket à l'adresse VPN ;
- événement serveur `client.windows.kerberos`, résultat **issued**, utilisateur SID 1119, cible rdc-07, le **9 novembre à 18:06:00.6426971 UTC** ;
- nouveaux événements issued à 18:06:43, 18:07:21 et 18:07:52 UTC pendant le fonctionnement normal : ce sont les renouvellements de droits de la même session, pas des commandes Connect supplémentaires.

Le résultat serveur issued n'est possible qu'après contrôle de l'identité Windows et du paquet Kerberos dans le code déployé. Le client exige également l'en-tête de confirmation Kerberos avant d'accepter le grant signé, lui-même lié au certificat du poste et au profil réseau. Aucune authentification NTLM de repli ni saisie de mot de passe n'a été utilisée.

Le test TCP prouve la joignabilité du port SMB par le tunnel ; il ne prouve pas une authentification SMB ni la lecture d'un partage. Aucun test supplémentaire de débit, redémarrage, mobilité ou panne n'a été ajouté. L'updater reste volontairement manuel et arrêté ; sa livraison automatique et le rollback distribué ne sont pas qualifiés par ce déploiement.

**État final : VPN laissé Connected, interface Kermaria VPN ouverte, client et API 0.6.1.**

## Preuves et retour arrière

Preuves publiques sous `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\deploy-061-kerberos-20261109` : `client-install-result.json`, `server-deployment-result.json`, `native-connection.json`, `server-kerberos-evidence.json`, `client-final-state.json` et `result.json`. Signatures et journal MSI accompagnent le déploiement. Les scripts de pose sont dans `ops/production` et sont bornés aux UUID et artefacts de cette paire.

La sauvegarde cliente des profils est dans le répertoire protégé `C:\ProgramData\KermariaVpnL3Active\before-061-kerberos-20261109`. Sur SRV-25, le chemin de service et les configurations précédents restent dans `C:\KermariaQualification\Deploy061Kerberos-20261109`, sous ACL privilégiées ; ces fichiers peuvent contenir des secrets et ne sont pas inclus dans les preuves publiques ou Git. L'ancien module API est conservé. Un retour doit commencer par déconnecter/arrêter le tunnel avant de restaurer les pointeurs de configuration ; il ne doit jamais restaurer une ancienne valeur de journal anti-rejeu ni réactiver implicitement l'autorité pilote. Aucun retour arrière n'a été nécessaire pendant cette pose.
