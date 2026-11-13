# Client SCM L3 Wintun — LAB_ONLY

L'entrée `Kermaria.Agent.exe --service-l3-lab` est réservée au service SCM distinct **KermariaVpnL3LabClient**. Elle ne remplace pas `--service-lab` ou `--service-lab-pilot`. Aucune installation ni activation du service n'est effectuée par ce changement. Au lancement, le service interroge SCM et refuse tout type de démarrage autre que manuel (`SERVICE_DEMAND_START`). Le service doit être exécuté sous LocalSystem pour que l'interface accepte son identité. Son compte doit pouvoir lire la configuration, les magasins machine et la clé privée. Au démarrage, il reste au repos : aucune configuration, connexion ni ouverture Wintun n'est entreprise avant une commande locale `Connect`. Un échec de session produit l'état `Faulted`, sans reconnexion automatique. `Running` signifie que le service de contrôle écoute, pas qu'une session est admise ni que du trafic fonctionne.

## Contrôle local et interface

Le pipe distinct `KermariaVpnL3LabControlV1` n'accepte que les jetons SYSTEM ou membres effectifs des Administrateurs locaux ; l'accès réseau est refusé par DACL et contrôle d'identité. Utiliser une session administrateur élevée. Chaque connexion porte un défi aléatoire, une seule requête bornée et une commande typée `Connect`, `Disconnect` ou `Status`. Les décisions et fins de session sont journalisées dans Application sans secrets. Une commande `Connect` lit alors la configuration protégée et lance une unique tentative ; elle ne peut pas se superposer à une session ou un drainage. `Disconnect` demande l'annulation ; l'arrêt SCM annule et attend lui aussi le drainage, dans le délai de l'hôte SCM existant.

Les états sont `Idle`, `Connecting`, `Connected`, `Disconnecting` et `Faulted`. `Connected` n'est annoncé qu'après contrôle de l'admission KVP3 et ouverture de la session Wintun ; il est retiré au début du drainage si une pompe s'arrête. Ce statut ne prouve pas la circulation de paquets de bout en bout. L'interface séparée `Kermaria.L3Lab.Client` présente ces états et les boutons ; elle vérifie que le processus serveur du pipe est LocalSystem avant d'envoyer une commande. Aucun profil ni secret n'est conservé par l'interface ; le fichier machine reste l'unique configuration. La fenêtre doit être lancée avec un jeton administrateur élevé.

## Configuration persistante

Un administrateur autorisé doit provisionner **`%ProgramData%\KermariaVpnL3Lab\client.json`**, répertoire et fichier existants sur un volume fixe local. Le propriétaire du fichier et du répertoire doit être SYSTEM ou Administrateurs ; aucune ACE effective d'autorisation d'écriture, suppression, changement de droits ou prise de possession ne doit être accordée à une autre identité. Les ancêtres sont vérifiés pour la suppression et les changements de droits ; les liens de réanalyse et DACL absentes sont refusés. La configuration est lue au démarrage uniquement. L'approvisionnement et les ACL ne sont pas créés automatiquement. Le contrôle reprend le chargeur de profils existant : une modification administrative concurrente ou une restauration par un administrateur fiable ne constitue pas une protection anti-retour arrière.

Exemple de **schéma fictif**, à remplacer intégralement par les identités et adresses d'un laboratoire isolé autorisé :

```json
{
  "Mode": "LAB_ONLY",
  "LocalMac": "020000000001", "PeerMac": "020000000002",
  "LocalIp": "198.18.0.10", "PeerIp": "198.18.0.11",
  "Port": 12, "Vlan": 7, "Revision": 4,
  "DllPath": "C:\\KermariaLab\\wintun.dll", "AdapterName": "Kermaria Lab",
  "TransportLocalIp": "198.18.1.10", "TransportRemoteIp": "198.18.1.11", "TransportRemotePort": 4433,
  "ServerName": "server.lab", "Organization": "lab", "Hub": "hub",
  "RootSha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "ClientSha256": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
}
```

Les empreintes de l'exemple ne sont pas des certificats utilisables. `RootSha256` identifie exactement une CA dans `LocalMachine\Root`, `ClientSha256` exactement un certificat avec clé privée dans `LocalMachine\My` ; chaîne, usage client, validité et révocation sont vérifiés. La session TLS vérifie aussi le serveur et son nom. Le fichier JSON refuse champs inconnus ou dupliqués. Les adresses de transport sont limitées à loopback ou à une paire `198.18.0.0/15` ; cela ne démontre pas l'isolation réseau. MAC, adresses IP, port, VLAN et révision sont explicites : l'admission KVP3 doit correspondre à la MAC locale, au port, au VLAN et à la révision ; le pont filtre les deux MAC et IP dans les paquets. La révision n'est pas un compteur anti-rejeu persistant : une ancienne configuration autorisée peut être restaurée par un administrateur. La politique du pair est locale et doit être provisionnée de manière fiable ; elle n'est pas une politique signée distribuée.

La DLL doit être `wintun.dll` locale absolue et correspondre au SHA-256 officiel AMD64 Wintun 0.14.1 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE` intégré au code. Le fichier reste ouvert sans partage d'écriture ni de suppression pendant le chargement et l'utilisation. Par défaut, le service ouvre un adaptateur déjà présent. Pour autoriser explicitement la création à la première utilisation, ajouter les trois propriétés suivantes dans la configuration protégée :

```json
"CreateAdapter": true,
"TunnelType": "Kermaria Lab",
"ExpectedGuestSmbiosUuid": "12345678-1234-1234-1234-123456789abc"
```

L'UUID ci-dessus est fictif ; fournir l'UUID exact `Win32_ComputerSystemProduct.UUID` de la VM invitée autorisée, distinct de son identifiant Hyper-V. UUID nul ou tout à `f`, type absent ou options de création sans `CreateAdapter: true` sont refusés. Les noms d'adaptateur et de type sont bornés à 127 caractères, sans caractères de contrôle ni espaces en début ou fin. Immédiatement après l'admission KVP3 et avant l'ouverture/création, le service exige une unique entrée WMI par classe, `HypervisorPresent=true`, fabricant `Microsoft Corporation`, modèle `Virtual Machine` et UUID SMBIOS correspondant ; il refuse aussi les noms RDC-07, SRV-01 et commençant par KERMARIA. Un échec WMI ou toute identité absente, ambiguë ou différente ferme la session. Ces critères limitent cette option aux invités Hyper-V ; ils sont des garde-fous et ne prouvent pas à eux seuls l'autorisation ni l'isolation de la VM, notamment face à une identité falsifiée.

La création Wintun peut installer un pilote et modifier l'adaptateur : elle exige une autorisation distincte pour la VM et le paquet exacts avant toute recette réelle. Le code ne crée rien avant l'admission et le contrôle VM. Le service ne modifie aucune adresse, route ou DNS. Un arrêt SCM annule les pompes, attend leur drainage puis ferme session, adaptateur et DLL ; si le délai SCM existant de cinq secondes expire, le service signale une erreur et la fermeture complète n'est pas démontrée.

## Validation et limites

Le service utilise `L3ControlPipeLab.cs`, `L3ServiceLab.cs`, `L3WintunBridgeLab.cs` et `Program.cs` ; les tests ciblés sont dans `L3WintunBridge.Tests`. Le nouveau projet WPF indépendant est `Kermaria.L3Lab.Client`. Le wrapper Wintun préexistant ne change pas.

La compilation Release et les tests avec doubles ne prouvent ni les ACL effectives d'un déploiement, ni le refus d'un jeton non administrateur réel, ni l'inscription ou les signaux SCM réels, ni le chargement de la DLL/pilote, ni un échange réseau Windows. La fenêtre n'a pas été testée visuellement ni connectée à un service réel. Aucun service n'a été créé ou démarré pour cette modification. Aucune qualification native, de bout en bout ou production n'est revendiquée. Les vérifications d'ACL par chemin reposent sur la stabilité des répertoires administrativement protégés et ne constituent pas une preuve face à un administrateur concurrent. Une future recette isolée devra vérifier les ACL et le mode manuel réels, puis les transitions SCM et le drainage, avec une VM, un paquet et une création de pilote explicitement autorisés, ou avec un adaptateur déjà présent, sans modifier route/DNS.
