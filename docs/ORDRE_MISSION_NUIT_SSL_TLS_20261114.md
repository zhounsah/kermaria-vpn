# Kermaria VPN — ordre de travail autonome de nuit (14/11/2026)
Branche : feat/ssl-tls-primary-20261114 ; HEAD initial 1a6bfdb8cf05636ad5e3d863dbd8ce7f62fe3f8d.

**Lis avant d'agir** : AGENTS.md, docs/RESULTATS_SSL_TLS_20261114.md, docs/QUALIFICATION_WSS_PROXY_20261114.md, docs/REORIENTATION_SSL_TLS_20261114.md et la mission E2E dans le dépôt principal : docs/MISSION_CODEX_SSL_TLS_E2E_20261114.md.

## Mandat autonome
Travaille continuellement tant que la session et ses outils le permettent. Ne t'arrête pas au premier échec ou au manque de réponse de l'utilisateur : avance vers le prochain chantier indépendant. Tu peux étudier le code, développer, corriger, compiler, tester, créer des branches/worktrees, déléguer à des sous-agents aux fichiers distincts, intégrer et committer des contributions revues et vérifiées. Ne redemande pas la permission pour chaque action courante réversible déjà couverte par le LAB.

Tu peux utiliser uniquement le LAB isolé de SRV-01 sur le vSwitch Private KVP-SPEED8, après vérification des VMId, de l'isolement et des checkpoints : KVP-MANAGED-CTRL-LAB, KVP-SPEED8-CLIENT-20261110, KVP-NATIVE-WIN-GW-20261110, KVP-SPEED8-SERVER-20261110. Administrer les services et configurations de test strictement LAB_ONLY lorsque l'accès existant est autorisé et le retour arrière crédible. Ne jamais forcer l'accès invité.

## Priorités
1. TLS 1.3/TCP 443 natif : listener Windows/serveur, ALPN kermaria/3, mTLS X.509, chaîne/EKU, CRL base et delta, échec fermé pour tout refus de signature, admission ou révocation. Vérifier les adresses cibles et le port avant tout changement.
2. E2E L3 Windows : Wintun approuvé, profil réellement admis, IP/routes/split-DNS, trafic ICMP/TCP/UDP bidirectionnel, révocation et rollback. Si la politique signée officielle manque, garder BLOCKED et continuer les autres travaux.
3. L2/hubs/ACL : transport Ethernet, ARP, multiplex, isolation et refus des accès transverses. NDIS natif seulement avec un pilote déjà correctement signé et autorisé ; phase 10 gelée.
4. Résilience : Always On avant session, coupures TCP/reconnexion, identité et politique revalidées, arrêt propre, contrôle OS réel, protections de mémoire/backpressure.
5. Mesures : débit réel du tunnel, RTT, CPU, retransmissions, pertes et comportement TCP-over-TCP ; séparer tests LOOPBACK, UNIT et NATIVE E2E.
6. Gestion Web et proxy : Web -> API -> agent ; WSS gestion n'est pas WSS données. HTTP CONNECT et WSS données sont des fonctions distinctes à développer/tester ; OpenVPN/SSTP restent des passerelles distinctes.
7. HA isolée : quorum/fencing, deux nœuds et témoin indépendants, absence de split brain et trafic maintenu ou repris pendant bascule.

## Si blocage
Rev2 Rust est expirée et client révoqué ; la fixture rev7 n'est pas une autorisation. Ne contourne pas le refus du signataire rev3 et ne fabrique aucune politique valide artificielle. Si manque de certificat, accès, signature ou pilote : documente une fois, exécute tests négatifs/isolés permis, puis passe aux fonctionnalités indépendantes. Ne contourne ni Secure Boot, ni ACL, ni approbations, ni nettoyage rejeté « blocked by policy ». Ne confonds jamais handshake TLS, service Running ou trafic loopback avec un VPN Windows opérationnel.

## Frontières strictes
Aucune modification de SRV-24/25, SoftEther, AD CS réel, GPO, VLAN, DNS et pare-feu de production, postes réels ou publication internet du port 443. QUIC/UDP conservé intégralement, mais développement actif gelé. Aucun effacement destructif, restauration de checkpoint ou opération risquée hors périmètre sans accord. Préserver tout code non lié.

## Organisation et fin
Orchestrateur : intégration, validation native et commits. Sous-agent A : serveur/moteur TLS ; B : agent Windows L3/Always On ; C si utile : proxy/WSS/performances ou HA, sans chevauchement de fichiers. Après chaque lot, revoir diff, tester, corriger et committer les changements validés.
Prouver chaque résultat par date, commit, versions, VM, cert public, politique approuvée, identité, ports, routes, logs et trafic réel. État des sous-phases 11.1, 11.2, 12.1, 12.2, 12.3, 12.4 : PASS_NATIVE_E2E / PASS_LOOPBACK / PASS_UNIT / PARTIAL / BLOCKED_EXTERNAL / NOT_TESTED.
En fin de session, rédiger docs/RESULTATS_NUIT_SSL_TLS_20261114.md : changements, commits, tests, preuves, blocages, 3 prochaines actions. Ne déclarer les phases 11/12 finies que lorsque leur recette native complète est prouvée.

## Pilotage obligatoire et économie de tokens
Lis en priorité docs/PLAN_EXECUTION_SSL_TLS_20261114.md : les gates G0-G8 et leurs conditions de sortie sont le plan directeur de la nuit. Respecte le plafond de deux sous-agents, les tests ciblés en boucle de développement, une seule campagne globale de clôture et le refus de répéter un blocage d'autorisation inchangé. Le plan fonctionnel historique est une référence, pas une invitation à lancer tous les chantiers à la fois. Documente seulement les changements significatifs.
