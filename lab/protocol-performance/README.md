# Campagne de performance VPN sur Windows

Le lanceur reprend la méthode iperf3 de Speed8. Il utilise un transport VPN déjà admis, une source IPv4 et un index d’interface explicites. Le même lanceur sert au natif, à SoftEther et aux versions Kermaria avant/après. Le coordinateur détient la configuration et le cycle ON/OFF du produit.

## Prévol et mesure

1. Préparer un dossier d’exploitation privé et un reçu identifiant les deux machines, les versions Windows, le trajet, le mode de sécurité, le débit du lien, MTU, offloads et coactivité. Relever les binaires effectivement utilisés, leur origine de fabrication, les quotas signés et effectifs, et les interfaces par GUID. Conserver la version et les empreintes des outils sur les deux extrémités. Les champs `Scenario`, `Engine` et `Receipt` n’acceptent que des identifiants courts. Donner le même `Scenario` aux quatre étapes d’un trajet comparable.
2. Vérifier la connexion, la route dans les deux sens et l’index positif donné au lanceur. Tester une première charge courte hors statistique. Réserver le même numéro de port TCP/UDP sur le pair, dans le périmètre de recette. Windows peut réserver certains ports UDP, indépendamment de TCP. Lire `netsh interface ipv4 show excludedportrange protocol=udp` en cas de refus d’ouverture. Garder les exclusions et protections en place.
3. Ouvrir un seul serveur iperf3 sur l’adresse du pair, depuis le canal opérateur. Utiliser uniquement le port et les règles de recette déjà autorisés. Arrêter cette instance à la fin, puis vérifier sa fermeture. Valider préalablement les SHA-256 et la version de son exécutable et de ses dépendances.

```powershell
# Pair. $iperf, $peerIp et $port sont fixés dans le prévol.
& $iperf -s -4 -B $peerIp -p $port -J
```

Sur le client, utiliser Windows PowerShell 5.1 ou PowerShell 7 sur Windows. L’exemple définit une cellule complète par direction pour chaque charge. Prévoir un répertoire de sortie neuf et distinct à chaque étape.

```powershell
$run = @{
    SourceAddress = $clientIp
    PeerAddress = $peerIp
    InterfaceIndex = $clientIndex
    Port = $port
    IperfPath = $iperf
    IperfSha256 = 'BCAFBA4AFF825FA94685B6B3D049F8B1338C69E6DC1D06E6A00AC046191E4999'
    CygwinSha256 = 'D66788FCE4EF1CE787FC1A83F2DD1E063E58BBF0D48AD93164EE195A983C035E'
    Scenario = 'trajet01-tls-l2'
    Stage = 'Before'
    Engine = 'tls-tcp-l2'
    Receipt = 'recu01'
    OutputDirectory = $out
    Passes = 3
    Seconds = 15
    TcpStreams = @(1,4)
    UdpMbps = @(10,50)
    EnduranceSeconds = 180
}
& .\lab\protocol-performance\Invoke-VpnPerformance.ps1 @run
```

Les pins de l’exemple correspondent au [portage Windows 3.22 utilisé par Speed8](https://github.com/ar51an/iperf3-win-builds/releases/tag/3.22). Ils accompagnent le paquet validé pour le banc. Pour un autre paquet approuvé, entrer les pins de ce paquet. Le lanceur vérifie les résultats iperf3 et relit sa route et sa MTU avant et après chaque charge. Une route différente, un tuple différent, une erreur iperf ou un résultat incomplet arrête la série. Garder le dossier échoué pour le diagnostic. Les sorties brutes sont privées et les fichiers `.err` peuvent être vides. Voir aussi la [documentation iperf3](https://software.es.net/iperf/invoking.html).

Rejouer les quatre étapes à niveau de trafic comparable. `Native` utilise le trajet de référence sans VPN et `SoftEther` le trajet de référence VPN. `Before` utilise l’ancienne version Kermaria et `After` le candidat. Répéter pour TLS/TCP L2 et L3, WSS, HTTP CONNECT, OpenVPN, SSTP, WireGuard et chaque mode IPsec/L2TP actif. `-TcpOnly` permet un prévol sans test UDP ou une série où la capacité de transporter UDP est explicitement hors scénario. Les charges UDP sont plafonnées à chaque valeur offerte. Ajuster le plafond et la taille au même niveau sur toutes les étapes d’un scénario. Monter graduellement à partir de la capacité observée, puis rejouer les mêmes valeurs. La fenêtre omise d’une seconde précède la durée mesurée. La charge d’endurance est facultative et s’applique séparément à chaque sens avec le dernier nombre de flux TCP demandé.

Le débit utile vient du récepteur. Les retransmissions viennent du compteur de l’émetteur lorsqu’il est exposé. Les données ICMP donnent min, médiane, p95 par rang supérieur et nombre de réponses. La valeur sous 1 ms est représentée par 0 ms dans le calcul et comptée explicitement. La sonde IPv4 DF cherche le plus grand écho observé sous son plafond. Le résultat est une borne observée, avec des causes d’échec possibles autres que la fragmentation. L’option `-DfCeiling` adapte le plafond au scénario. Employer `-SkipIcmp` uniquement si la mesure n’est pas réalisable et conserver le motif dans le reçu.

Le scénario documente les sessions du moteur réellement observées. Quatre flux iperf d’un poste constituent une seule charge multi-flux et se distinguent d’un essai multi-client. Pour approcher la saturation réelle des files, corréler les compteurs d’admission, de files pleines et de rejets d’offload à la même session et aux fenêtres de charge. Lire les relevés au travers du contrôle autorisé du protocole et vérifier que les identités ou générations de compteurs concordent. Un code de succès du lanceur démontre la mesure. L’autorisation, la révocation, l’isolement, les refus et les conditions de retour du service restent des preuves distinctes.
