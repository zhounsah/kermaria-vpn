# L2TP/IPsec et IKEv2 · localisation des pertes sous charge

Le relevé initial de Guilhem montrait une forte densité de retransmissions L2TP/IPsec et des retransmissions en IKEv2 à quatre flux. Le rejeu direct Windows/WSL2 local mesure séparément la progression PPP, les rejets de la socket L2TP et la vérification d’ordre des SA ESP. Il réutilise le banc Linux négociant avec des certificats éphémères, strongSwan 6.0.4, xl2tpd 1.3.20, pppd 2.5.2 et iperf3 3.20 épinglé. Tous les namespaces sont privés et le parent Linux de test retrouve ses routes, liens et registre initial. Les échanges positifs, le blocage après retrait de la SA et la restitution des ressources passent. Le parcours géré Windows demeure à mesurer. [Fenêtres de Guilhem](../guilhem/mesures.json) · [27 fenêtres de reprise](ipsec-ppp-linux.csv)

## L2TP/IPsec et PPP

Sur les 16 fenêtres L2TP, les paquets PPP émis moins ceux reçus égalent exactement les rejets de la socket UDP L2TP sur le récepteur et `UdpRcvbufErrors`. Pour le premier retour P4, 70 979 paquets PPP émis, 70 403 reçus, et 576 rejets de socket. Iperf donne 991 retransmissions. Les 16 fenêtres comptent zéro `XfrmInStateSeqError`. Cette partie de la perte arrive après ESP, avant remise au PPP.

| Cas TCP P4 | Débit utile min–max (Mbit/s) | Rejets de socket min–max | Retransmissions min–max |
| --- | ---: | ---: | ---: |
| Aller, offre libre | 279,24–315,99 | 957–1 086 | 1 541–1 921 |
| Retour, offre libre | 227,11–336,48 | 576–1 206 | 991–1 956 |
| Retour, offre 200 Mbit/s agrégée | 199,86–199,88 | 727–958 | 1 038–1 343 |
| Retour, MSS demandé de 1 120 octets | 235,85–304,69 | 821–1 323 | 1 282–2 319 |

Le débit offert et la taille des segments ne suppriment pas les rejets aux réglages testés. La prochaine expérience du propriétaire de ce composant consiste à observer le drainage et la taille de la file L2TP, à charge comparable. Tester un budget de réception par socket s’il existe dans le fournisseur retenu. Mesurer la mémoire et l’isolation avec plusieurs clients avant intégration. Le correctif OpenVPN et les valeurs de son tampon ne s’appliquent pas directement à L2TP.

## IKEv2 ESP direct

Sur les onze fenêtres IKEv2, `UdpRcvbufErrors` reste à zéro dans le namespace récepteur. Les erreurs `XfrmInStateSeqError` augmentent et corroborent l’ordre de grandeur des retransmissions. Sur les neuf fenêtres qui lisent aussi les compteurs des SA, la totalité de ces erreurs correspond à `replay-window` et les compteurs de doublons et d’intégrité restent à zéro. Le noyau incrémente cet indicateur lorsque le contrôle d’ordre rejette le paquet. Les compteurs de SA distinguent les séquences en dehors de la fenêtre et les répétitions déjà vues. [Validation de la séquence ESP](https://github.com/torvalds/linux/blob/v6.18/net/xfrm/xfrm_input.c) · [Compteurs d’ordre et de doublons](https://github.com/torvalds/linux/blob/v6.18/net/xfrm/xfrm_replay.c)

| Cas TCP P4 | Débit utile min–max (Mbit/s) | Erreurs de séquence XFRM min–max | Retransmissions min–max |
| --- | ---: | ---: | ---: |
| Aller, offre libre | 4 413,85–5 434,21 | 2 251–5 570 | 2 311–5 632 |
| Retour, offre libre | 3 898,19–5 489,65 | 2 764–6 062 | 2 800–6 112 |
| Retour, offre 1 000 Mbit/s agrégée | 1 000,66–1 000,82 | 583–953 | 583–953 |

L’offre inférieure réduit le nombre brut de rejets par fenêtre, avec des rejets persistants par volume livré. Le banc n’identifie pas la source du réordonnancement. La validation proposée pour le propriétaire est de mesurer sa profondeur sur le trajet à qualifier, vérifier si le phénomène se concentre par file ou cœur et corréler les compteurs par SA, le CPU et les paquets utiles. Conserver l’anti-rejeu et l’intégrité actifs. Le banc ne justifie aucun changement de protection.

## Rejeu local

Le profileur accepte les binaires et paquets isolés déjà vérifiés. Utiliser iperf3 SHA-256 `41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6`. Le jeu d’entrée comporte `libstrongswan strongswan-libcharon strongswan-charon strongswan-swanctl libstrongswan-standard-plugins xl2tpd ppp iptables libpcap0.8t64 libip4tc2 libip6tc2 libnetfilter-conntrack3 libnfnetlink0 libnftnl11 libxtables12 libmnl0`. L’extraction reste hors hôte. Le miroir ne fournissait plus libpcap 1.10.6-1ubuntu1.1. La version 1.10.6-1ubuntu1 du dépôt de base a été obtenue avec contrôle SHA-512 APT. Le premier préparatif chroot a échoué avant mesures. Le rejeu reprend les fichiers NSS et bibliothèques nécessaires du banc de baux existant. Le chargeur du profil rapporte parfois une bibliothèque de plugin comme facultative dans l’inventaire. Les deux SA, les ICMP avant rejet, le trafic, les compteurs et les restitutions ont été effectivement contrôlés ensuite.

Exécuter depuis Linux LAB dans des namespaces privés réseau, montages et PID, avec `/run` et `/dev/shm` sur des tmpfs privés. Le lanceur contrôle une interface locale unique, le registre de namespaces vide et le marqueur de son `/run` privé. Fournir l’iperf approuvé dont les bibliothèques sont accessibles dans ces namespaces.

```bash
unshare --mount --net --pid --fork --kill-child --mount-proc --propagation private -- sh -eu -c '
  mount -t tmpfs -o mode=0755,size=4m tmpfs /run
  mount -t tmpfs -o mode=1777,size=192m tmpfs /dev/shm
  mkdir /run/netns
  touch /run/robert-ipsec-private
  exec timeout --signal=TERM --kill-after=8s 120s python3 -B "$1" --lab-only     --packages "$2" --iperf "$3" --output "$4"
' sh "$profiler" "$package_dir" "$iperf" "$private_receipt"
```

Le profileur utilise `xfrm state list nokeys` et ne restitue que les compteurs agrégés. Les paramètres de maîtrise du banc et du noyau restent ceux de la fixture directe.
