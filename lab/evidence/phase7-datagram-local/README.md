# Phase 7 — PMTU DATAGRAM, LAB_ONLY

Deux namespaces Linux isolés reliés par une paire veth, sans route par défaut ; TAP et processus de banc dans chaque namespace. Ce banc point à point mTLS est distinct du serveur Kermaria et ne prouve rien sur deux VM ou Windows. Une session neuve par profil. Après un ping initial, une charge TCP de 2 048 écritures de 1 400 octets est lancée. Le marqueur confirme le premier envoi et un processus client encore actif ; les deux interfaces veth passent ensuite de 1500 à 1280. Netem est appliqué dans les deux sens avec graine 42 pour 1 et 5 %. Une série unique par profil ne suffit pas à quantifier la fiabilité.

| Délai socket TCP | Perte configurée par direction | Octets TCP reçus / 2 867 200 | Sorties client/serveur | Première détection Quinn côté client |
|---|---:|---:|---|---|
| 3 s | 0 % | 2 867 200 | 0 / 0 | observée, journaux sans horodatage |
| 3 s | 1 % | 4 200 | 1 / 1 | non observée dans les échantillons |
| 3 s | 5 % | 2 800 | 1 / 1 | non observée dans les échantillons |
| 15 s | 0 % | 4 200 | 1 / 1 | +27,56 s, après l’échec TCP |
| 15 s | 1 % | 2 867 200 | 0 / 0 | +7,56 s |
| 15 s | 5 % | 2 800 | 1 / 1 | +13,56 s, avant l’échec TCP |

Les temps sont les premiers échantillons de diagnostic à deux secondes d’intervalle après la transition, non l’heure exacte de l’événement. Quand elle est détectée, le diagnostic indique une baisse du MTU UDP Quinn de 1452 à 1200 et du plafond DATAGRAM de 1414 à 1162. Les échecs TCP indiquent des délais de réception et d’émission ; les résultats positifs et négatifs montrent une variabilité, y compris à 0 % netem. Les pings ou petits datagrammes UDP reçus ensuite ne valident pas le transfert TCP. Les UDP applicatifs sont identiques : le compteur ne prouve pas leur unicité.

Dans l’essai 0 % / 15 s, netem indique zéro paquet perdu, le récepteur a reçu seulement 4 200 octets TCP et a montré un réassemblage partiel en attente par intermittence. Le premier échantillon suivant la transition côté client montre 25 pertes QUIC, un plafond 1414 et aucun trou noir détecté ; le premier indicateur apparaît à +27,56 s. Les deux PCAP de contrôle contiennent chacun 69 unités capturées, aucun ICMP fragmentation-needed et trois UDP IPv4 DF de longueur supérieure à 1280 : deux avant la transition et un à +3,4 ms, pendant la modification successive des deux liens. Les unités capturées peuvent être agrégées par GSO : leur taille ne prouve pas la taille sur le fil. Le trafic QUIC chiffré et l’absence de compteur d’expiration interdisent d’identifier le fragment KVD1 ou le segment TCP précis manquant. Ce constat rend plausible un défaut de feedback de chemin assez rapide, sans établir la cause interne chez Quinn.

Un essai distinct à 1 % / 15 s a activé une heuristique expérimentale locale de réduction du plafond des fragments après pertes : transfert complet, activation à +0,69 s et indicateur de trou noir natif présent au premier échantillon suivant, +1,53 s. On ne peut attribuer le succès à l’heuristique ; les captures montrent encore des unités GSO supérieures à 1280 et ne prouvent pas la taille émise sur le fil. Cette heuristique et son option ne sont pas livrées. L’empreinte du binaire essayé reste dans le dossier d’essai ; ce résultat isolé ne valide pas une solution.

Les dossiers `phase7-netns-1400-loss0/1/5`, `phase7-netns-timeout15-loss0`, `phase7-netns-timeout15-loss1-r2`, `phase7-netns-timeout15-loss5` et `phase7-netns-fallback15-loss1` contiennent `transition.json`, `netem-before/after`, `bench-*.log`, les résultats TCP/UDP/ICMP, les PCAP et `cleanup.json`. Les sept nettoyages attestent les namespaces absents et zéro processus possédé vivant. Aucun certificat ou secret n’est conservé. Les empreintes reflètent les sources observées par le banc au démarrage ; certaines sources ont évolué pendant les campagnes, le hash du binaire est donc le repère effectif pour chaque essai. Les captures sont limitées à 500 trames.

Pour reproduire, compiler les binaires comme dans l’ADR 006 puis lancer séparément chaque profil, avec un répertoire neuf ; les essais ne doivent pas tourner en parallèle car le marqueur TCP `/tmp/kvp-tcp-active` est partagé.

```sh
TMPDIR=/tmp KVP_LAB_TCP_TIMEOUT=15 python3 lab/linux/mesurer-mtu-dynamique-netns.py --binary /root/kvp-p7-target/debug/kvp-transport-tap-lab --charge /root/kvp-p7-charge --loss 0 --evidence /chemin/neuf-0
# Répéter avec --loss 1 puis --loss 5 et des répertoires neufs.
```

`tests.txt` et `build.txt` concernent les tests et le build locaux, indépendants de cette campagne ; deux benchmarks ignorés ne sont pas comptés comme tests exécutés. Le scénario QEMU avec deux VM reste non exécuté : l’image Alpine de référence était absente et son téléchargement a expiré. DATAGRAM reste exclu du serveur principal.
