# P5 — validation hors ligne du filtre WAN

Essai du 10 décembre 2026 sur RDC-07, dans le WSL existant, comme utilisateur non privilégié. Les entêtes sont synthétiques et lus depuis des fichiers PCAP. Aucune interface ouverte, aucune transmission, aucun accès VM ou tunnel.

| Fichier archivé | SHA-256 exact |
|---|---|
| [Script de rejeu](test_wan_filter.py) | `0436EA533CE1082721E2794AFC6DB0F3C6DEE129FDE429ECD8DEA3DEF42A3A73` |
| [Reçu JSON original](wan-filter-results.json) | `E871B8BE19F6AB0D5F80AA72733B929AB19D45CB7145933004B7B18ECA284E9D` |

Les **15 cas** ont passé avec tcpdump 4.99.6 et libpcap 1.10.6. Pour l’essai, les deux paquets Ubuntu ont été extraits dans un répertoire local sans installation, après vérification des SHA-256 du cache APT. Le filtre combiné retient IKE, ESP, NAT-T et les sondes ICMP/TCP en clair dans chaque sens, sur les seuls couples et ports de recette choisis. Le contrôle historique limité au couple WAN et à IKE/ESP ne retient aucune des quatre sondes en clair. Le filtre et les comptes sont dans le reçu.

Rejeu avec un exécutable tcpdump local, toujours en lecture de PCAP via `-r` :

```bash
python3 -B test_wan_filter.py --tcpdump "$(command -v tcpdump)" \
  --windows 10.245.230.3 --peer 10.245.230.2 \
  --lan-a 10.245.233.2 --lan-b 10.245.232.2
```

Les adresses reproduisent le banc historique pour le test de filtre. Le passage natif reste soumis aux adresses et ports approuvés dans sa fenêtre, à une capture WAN attestée et aux témoins de bonne exécution des sondes. Ce résultat ne valide ni une SA ni un refus de trafic réel. DEV2 reste arrêtée et le prévol Linux est suspendu en l’absence d’un canal approuvé ou d’un pair directement connecté.
