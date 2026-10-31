# Reproduire le laboratoire à deux VM — LAB_ONLY

## Campagne automatisée de la phase 4

Sous WSL Linux avec `root`, QEMU/KVM, TUN, GCC et Python `cryptography`, compiler les deux exécutables à partir des sources finales. La commande `cargo rustc` applique la liaison statique au **binaire final seulement**, sans imposer `crt-static` aux proc-macros :

```sh
CARGO_HOME=/mnt/c/Users/zhounsah/.cargo CARGO_TARGET_DIR=/root/kvp-native-target \
  cargo rustc --offline --locked -p kvp-server --bin kvp-server-lab -- -C target-feature=+crt-static
CARGO_HOME=/mnt/c/Users/zhounsah/.cargo CARGO_TARGET_DIR=/root/kvp-native-target \
  cargo rustc --offline --locked -p kvp-tap-linux --bin kvp-tap-linux -- -C target-feature=+crt-static
file /root/kvp-native-target/debug/kvp-server-lab /root/kvp-native-target/debug/kvp-tap-linux
python3 lab/linux/executer-labo-deux-vm.py \
  --server /root/kvp-native-target/debug/kvp-server-lab \
  --tap /root/kvp-native-target/debug/kvp-tap-linux \
  --iso /chemin/vers/alpine-virt-3.24.3-x86_64.iso \
  --evidence lab/evidence/phase4-qemu-nouvel-essai
```

Le script vérifie l'empreinte connue de l'ISO Alpine 3.24.3, impose des binaires statiques, crée deux QEMU et un namespace sans route par défaut, génère la politique v2, capture TAP et QUIC, vérifie les pings, le refus inter-organisations et l'absence de chemin de contrôle direct, puis arrête le laboratoire. Le dossier de preuve doit être neuf ou dépourvu de `validation.json`. La [preuve exécutée](../evidence/phase4-qemu-final-full/README.md) contient les empreintes et les PCAP. Les chemins `CARGO_HOME` et `CARGO_TARGET_DIR` ci-dessus reflètent l'hôte de cet essai : les remplacer selon l'installation locale ; ne jamais copier de clefs de test dans le dépôt.

Ce protocole a été exécuté le 31 octobre 2026 avec QEMU/KVM `10.2.1`, deux VM Alpine `3.24.3` démarrées depuis la même ISO **en lecture seule** et un serveur Kermaria dans un namespace réseau WSL sans interface physique. Il ne configure ni Hyper-V, ni VLAN, ni carte Windows. Voir [les captures et résultats](../evidence/phase3-qemu-two-vms/README.md).

## Préparer les fichiers

Compiler `kvp-server-lab` et `kvp-tap-linux` pour Linux x86_64 depuis le workspace Rust 1.88 ou plus récent. Pour la campagne enregistrée, Rust 1.88 sous Windows a produit des exécutables statiques `x86_64-unknown-linux-musl` à l'aide de clang/Zig dans une copie temporaire **sans espace dans son chemin** ; les empreintes exactes figurent dans le rapport de preuves. Une compilation native Linux avec les mêmes sources et `Cargo.lock` est la voie à privilégier pour une nouvelle campagne.

Télécharger l'[ISO Alpine virt x86_64 officielle](https://www.alpinelinux.org/downloads/) et vérifier son SHA-256. Préparer un dossier de partage temporaire avec `kvp-server-lab`, `kvp-tap-linux`, `ca.der`, `server.der`, `server-key.der`, `client-a.der`, `client-a-key.der`, `client-b.der`, `client-b-key.der`, `policy.json`, `policy.sig`, `policy-public.bin` et la clé secrète `journal-key.bin`. `generer-identites-lab.py` produit des certificats éphémères et une politique v2 signée pour `org-lab/l2`, ports 1/2, MAC `02:00:00:00:00:01/02` et ACL bidirectionnelle. Ce dossier contient des **clés privées temporaires** : accès restreint, aucun commit ni stockage durable.

## Topologie de contrôle, dans WSL uniquement

Vérifier que `kvpvmhost` et `kvpctlA/B` n'existent pas. En root dans la distribution de laboratoire :

```sh
ip netns add kvpvmhost
ip netns exec kvpvmhost ip link set lo up
ip netns exec kvpvmhost ip tuntap add dev kvpctlA mode tap
ip netns exec kvpvmhost ip tuntap add dev kvpctlB mode tap
ip -n kvpvmhost addr add 198.18.0.1/30 dev kvpctlA
ip -n kvpvmhost addr add 198.18.0.5/30 dev kvpctlB
ip -n kvpvmhost link set kvpctlA up
ip -n kvpvmhost link set kvpctlB up
ip -n kvpvmhost -br addr
ip -n kvpvmhost route
```

La dernière commande ne doit montrer **aucune route par défaut**. Ce namespace ne reçoit aucun `eth0`, bridge, veth vers l'hôte ou NIC physique. Les deux sous-réseaux de contrôle sont distincts ; aucun chemin direct A↔B n'a été configuré. L'adresse `198.18.0.0/15` est réservée aux essais et n'est acceptée par le transport que via ses fonctions `*_isolated_lab` et la liste exacte des pairs autorisés.

## Démarrer les deux VM

Depuis WSL, remplacer `ISO` et `SHARE` par des chemins locaux à l'ISO vérifiée et au dossier de partage temporaire ; ne pas modifier ce dossier tant que QEMU y accède. L'option `fat:ro:` est un disque virtuel **en lecture seule**. Lancer chaque commande dans son propre terminal :

```sh
ip netns exec kvpvmhost qemu-system-x86_64 -name KVP-LAB-A -accel kvm -cpu qemu64 -m 768 \
  -cdrom "$ISO" -boot d -drive "file=fat:ro:$SHARE,format=raw,if=virtio,readonly=on" \
  -netdev tap,id=ctl,ifname=kvpctlA,script=no,downscript=no \
  -device virtio-net-pci,netdev=ctl,mac=52:54:00:00:00:01 -nographic -serial mon:stdio -no-reboot
ip netns exec kvpvmhost qemu-system-x86_64 -name KVP-LAB-B -accel kvm -cpu qemu64 -m 768 \
  -cdrom "$ISO" -boot d -drive "file=fat:ro:$SHARE,format=raw,if=virtio,readonly=on" \
  -netdev tap,id=ctl,ifname=kvpctlB,script=no,downscript=no \
  -device virtio-net-pci,netdev=ctl,mac=52:54:00:00:00:02 -nographic -serial mon:stdio -no-reboot
```

Dans chaque console Alpine isolée, ouvrir le compte `root` de l'ISO live, puis `modprobe tun; mkdir -p /mnt/lab; mount -t vfat -o ro /dev/vda1 /mnt/lab`. Configurer uniquement la NIC de contrôle : A `ip addr add 198.18.0.2/30 dev eth0; ip link set eth0 up` ; B `ip addr add 198.18.0.6/30 dev eth0; ip link set eth0 up; ip route add 198.18.0.1/32 via 198.18.0.5 dev eth0`. Chaque VM doit joindre `198.18.0.1` mais ne doit posséder aucune route par défaut. Les guests ne disposent pas d'un backend QEMU `user` ni d'accès Internet.

## Démarrer Kermaria et prouver le trafic

Dans le namespace hôte, définir `KVPN_LAB_POLICY_ORGANIZATION=org-lab`, `KVPN_LAB_POLICY_JOURNAL_KEY` vers `journal-key.bin` et `KVPN_LAB_POLICY_STATE` vers un fichier local persistant du laboratoire, puis démarrer le serveur avec `KVPN_LAB_ALLOWED_PEERS=198.18.0.2,198.18.0.6`, le binaire du partage, `198.18.0.1:44555`, puis les six fichiers serveur/CA/politique indiqués dans l'usage de `kvp-server-lab`. La politique signée est vérifiée au démarrage ; TLS 1.3 authentifie chaque VM et le serveur attribue organisation, hub, port et MAC. Aucun bridge physique n'est créé.

Dans A, lancer `kvp-tap-linux` avec `KVPN_LAB_LOCAL_IP=198.18.0.2`, TAP `kvplaba`, serveur `198.18.0.1:44555`, nom TLS `localhost`, CA, certificat/clé A et `org-lab l2`. Dans B, utiliser `.6`, `kvplabb` et certificat/clé B. Après le journal `tap_open`, configurer les TAP **dans leurs VM** :

```sh
# VM A
ip link set kvplaba address 02:00:00:00:00:01
ip addr add 192.0.2.1/24 dev kvplaba
ip link set kvplaba up
ping -n -c 3 -W 2 -I kvplaba 192.0.2.2
ip neigh show dev kvplaba

# VM B
ip link set kvplabb address 02:00:00:00:00:02
ip addr add 192.0.2.2/24 dev kvplabb
ip link set kvplabb up
ping -n -c 3 -W 2 -I kvplabb 192.0.2.1
ip neigh show dev kvplabb
```

Capturer `kvplaba` et `kvplabb` dans les invités et `kvpctlA/B` dans le namespace hôte. Le petit programme `capturer-tap.c` capture en PCAP dans un invité après compilation Linux, par exemple `gcc -static -O2 -Wall -Wextra -Werror -o capturer-tap lab/linux/capturer-tap.c` sur une machine Linux de construction ; `capturer-ethernet.py` sert côté hôte. Le récepteur `recevoir-preuves.py` a transféré les archives de captures depuis les deux VM vers le dossier de preuves via les seules liaisons de contrôle. L'analyseur `analyser-preuves-vm.py` vérifie les PCAP, pings, interfaces, voisins et refus inter-organisation.

Tester également avec le certificat A et la demande `org-other/l2` : le client doit sortir en erreur avant de créer `kvplabdeny`. Aucun tunnel L2 n'est ouvert pour cette organisation. Vérifier par ailleurs que les invités ne se joignent pas directement sur leurs adresses de contrôle d'un sous-réseau à l'autre.

## Arrêt et retour arrière

Arrêter proprement les deux invités (`poweroff`), puis le serveur Kermaria et tout serveur de transfert temporaire. Vérifier `ip netns pids kvpvmhost` vide avant `ip netns del kvpvmhost`. Comparer `ip netns list`, les processus QEMU et les interfaces de l'hôte à l'état initial ; la campagne enregistrée ne laissait plus de namespace ni de QEMU. Effacer les clés privées et certificats temporaires par une procédure autorisée, en ciblant leurs chemins exacts. Aucun retrait de pilote Windows, route HOME.BZH ou VLAN n'est impliqué.
