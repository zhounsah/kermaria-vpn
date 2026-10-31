# Client TAP Linux — LAB_ONLY

Prototype de port Ethernet éphémère : après authentification mTLS et admission
du serveur, il crée exclusivement une interface TAP `kvplab...`, avec
`IFF_TUN_EXCL`, sans persistance, adresse, route ou bridge. À l'arrêt le
descripteur est fermé et le noyau supprime l'interface. La création nécessite
`/dev/net/tun` et `CAP_NET_ADMIN` dans un environnement de laboratoire isolé.
Ne jamais raccorder ce TAP à un réseau physique ou à un réseau de production.

La commande prend le nom TAP puis les arguments du client QUIC : adresse,
nom TLS, CA DER, certificat DER, clé PKCS#8 DER, organisation et hub. La MAC
de l'interface, configurée manuellement dans le laboratoire, doit correspondre
à la politique signée côté serveur ; les ACL restent fermées par défaut.
Les trames Ethernet courtes sans FCS, telles qu'ARP, sont complétées à 60
octets pour satisfaire le commutateur. Taille maximale sans VLAN : 1514 octets.
La perte de session ou la fermeture du processus ferme le TAP : aucune
reconnexion automatique. Aucune trame ou clé n'est inscrite dans les journaux.

Le transport reste limité à la boucle locale par défaut. `KVPN_LAB_LOCAL_IP`
active explicitement `connect_isolated_lab` pour une adresse `198.18.0.0/15`
dans un réseau de VM ou namespace sans interface physique ; le serveur doit
également déclarer les pairs exacts. Le [laboratoire à deux VM QEMU](../../lab/evidence/phase3-qemu-two-vms/README.md)
montre des TAP Linux, ARP et ping réels. Cette preuve n'implique aucun support
du pilote Ethernet Windows.
