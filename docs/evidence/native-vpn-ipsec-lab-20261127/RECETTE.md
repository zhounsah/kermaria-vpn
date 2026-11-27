# Recette isolée IKEv2 et L2TP/IPsec sur Kermaria-IPsec-A

27 novembre 2026. Le propriétaire désigne les VM Kermaria-IPsec. Le contrôle SSH avec clés d’hôte épinglées confirme A, B et `Kermaria-IPsec-Witness`. Corosync est quorate avec trois voix sur A et B. Le témoin exécute `corosync-qnetd`.

Les essais isolent le serveur et le client Linux dans deux espaces réseau reliés uniquement par une interface virtuelle. Les instances `charon-systemd` disposent chacune d’un montage `/run` distinct et utilisent le socket VICI prévu par AppArmor. strongSwan est en version `5.9.13-2ubuntu4.24.04.5`. Les clés de test sont générées pour chaque exécution et les fichiers sont retirés à la fin. Pour le test L2TP, les paquets Ubuntu `xl2tpd 1.3.18-1build2` et `ppp 2.4.9-1+1.1ubuntu4` sont vérifiés avec les SHA‑256 de l’index APT, puis extraits dans les montages privés de l’essai.

| Contrôle | Observation | Verdict |
|---|---|---|
| IKEv2 avec attribution d’une adresse | `swanctl --initiate` établit IKEv2 et le CHILD_SA. Le client reçoit `203.0.113.10/32`. `ping -I 203.0.113.10 -c 3 198.51.100.1` reçoit trois réponses et VICI compte trois paquets ESP dans chaque sens. Le ping échoue avant activation et après `swanctl --terminate`. | PASS en labo Linux |
| L2TP/IPsec et PPP | Le compteur nftables confirme le rejet d’une sonde UDP 1701 en clair. IKEv1 établit un CHILD_SA ESP en mode transport. `xl2tpd` ouvre une session PPP authentifiée avec `pppd`. `ping -I ppp0 -c 3 203.0.113.1` reçoit trois réponses. VICI compte 17 paquets ESP entrants et 19 sortants. Le trafic PPP s’arrête après la fermeture IPsec. | PASS en labo Linux |
| Retour à l’état de départ | Aucun espace réseau, processus, répertoire ou écoute VPN de test subsiste sur A. Corosync conserve trois voix et les services de production de la passerelle restent inactifs sur A. `TEST-DEBIAN13` a été rendue à son état arrêté. | PASS |
| Canal de gestion depuis SRV-25 avant le raccordement | Écoute SSH présente sur A. La connexion TCP/22 vers A échoue depuis SRV-25. Depuis A, `ip -4 route get 192.168.100.225` renvoie `Network is unreachable`. SRV-25 écoute toujours sur TCP 18443/2026 et son site-à-site détient UDP 500/4500. Voir le contrôle après ajout de la route et du filtre ci-dessous. | BLOCKED lors du prévol |
| Mise en service via le Web | Le fournisseur d’accès distant reste à intégrer au courtier. Les clients Windows, les autorisations Kermaria, le NAT partagé, la révocation gérée et WireGuard sans RRAS restent à qualifier. | NOT RUN |

Le test PPP utilise les paquets Ubuntu `xl2tpd` et `ppp` pour établir la faisabilité du chemin L2TP/IPsec. La qualification d’Accel-PPP, le fournisseur proposé pour le produit, reste distincte.

## Canal de gestion temporaire

Sur A, appliquer en mémoire la table `inet kermaria_recipe_srv25`, puis la route `192.168.100.225/32 via 172.16.90.254 dev mgmt0 proto static`. La chaîne d’entrée accepte uniquement `192.168.100.225` vers `172.16.90.5` sur TCP 22 pour cette source. Les autres entrées et le transfert depuis cette source via `mgmt0` sont rejetés. Le transfert IPv4 est désactivé sur A. Aucun fichier réseau, équipement UniFi ou service VPN n’a été reconfiguré.

Depuis `192.168.100.225`, TCP 22 rejoint l’écoute OpenSSH de A et TCP 443 échoue. Le filtre sur A a compté cinq paquets SSH acceptés et trois paquets rejetés. Le quorum reste à trois voix. La sonde des services de SRV-25 confirme la version 1.0.46, l’absence de `KermariaVpnNativeGateway` et les écoutes SSL-VPN ainsi que les ports du moteur site-à-site. Cette preuve concerne le transport SSH. Le code du courtier actuel attend un processus passerelle Windows vérifié et un pipe local. Le fournisseur Linux doit reconduire la vérification d’identité, le contrôle des révisions, la durée des baux et la révocation avant toute activation Web.

À la fin de la recette, retirer d’abord la route de retour exacte avec `ip -4 route del 192.168.100.225/32 via 172.16.90.254 dev mgmt0 proto static`, puis la table avec `nft delete table inet kermaria_recipe_srv25`. Les deux objets sont aussi supprimés au prochain redémarrage de A.
