# Passerelles VPN natives Windows

Le MSI serveur installe l’hôte `Kermaria.NativeGateway.Host.exe`, les fournisseurs RRAS et WireGuard, la sonde RRAS et WireGuardNT 1.1 dans le dossier `native-gateway`. Le manifeste signé du serveur contient leurs empreintes. Le module utilise un service SCM séparé, qui doit être configuré et enregistré par l’administrateur. Une installation du MSI seule ne crée aucun service natif, port d’écoute, pool, règle de pare-feu ou objet réseau.

## Première qualification avec IKEv2

1. Utiliser un hôte Windows Server et un rôle RRAS dédié. Fournir les informations de propriété du rôle, les réservations et pools, le NAT existant, le certificat et les identités depuis la configuration approuvée de cet hôte. Le rôle ne doit héberger aucune session tierce.
2. Configurer le courtier Managed Native compatible sur le même hôte et l’autorité associée. Le courtier fournit la préautorisation utilisateur Kerberos et le contrôle machine mTLS à la passerelle via un pipe local. La console commerciale standard du MSI ne configure pas ce courtier. Le contrat existant utilise le port TCP 5093 pour la confirmation mTLS.
3. Dans la configuration privée du service, renseigner le schéma `kermaria-native-gateway-runtime-v1`, la liste `"enabledProtocols": ["ikev2"]` et les données d’autorité IKEv2. Préparer la baseline sous LocalSystem avec `Kermaria.NativeGateway.Host.exe --prepare-baseline --config <chemin absolu>` pendant que le rôle RRAS dédié est arrêté. Vérifier le reçu `baseline-prepared`.
4. Configurer et démarrer le rôle dédié, puis enregistrer le service `KermariaVpnNativeGateway` sous LocalSystem, en démarrage manuel, avec l’exécutable installé et `--config <chemin absolu>`. Valider l’état du courtier, l’admission réelle IKEv2, le trafic autorisé et la fermeture du bail. Le module accepte un seul bail simultané, tous protocoles confondus.

L2TP/IPsec demande en plus la preuve du port natif exact, qui peut être relevée avec la sonde fournie. Pour WireGuard, placer une copie intacte de la DLL fournie dans un répertoire local avec ACL et propriétaire privés exigés par l’hôte. Épingler son SHA-256 dans la configuration. Ajouter `l2tp_ipsec` et `wireguard` à la liste seulement après configuration explicite. La sélection s’applique au redémarrage du service. Les configurations historiques sans liste conservent leurs trois fournisseurs. Une liste vide refuse tout protocole.

Avant une modification de la sélection, une mise à niveau ou une désinstallation, faire fermer les baux par le courtier et obtenir `prepared-shutdown`, puis arrêter le service natif. Avant de désinstaller le package, retirer aussi l’enregistrement SCM du module. Conserver la configuration et le journal durable dans leur répertoire privé.
