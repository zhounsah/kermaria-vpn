# Kermaria VPN — mission Codex : recette native TLS 1.3/TCP 443

Date de référence : 14 novembre 2026 (Europe/Paris).
Branche cible : feat/ssl-tls-primary-20261114 (HEAD vérifié : 1a6bfdb8cf05636ad5e3d863dbd8ce7f62fe3f8d).
Worktree cible : .codex/worktrees/ssl-tls-primary-20261114.
Objectif : convertir les tests TLS et fabric sur loopback en preuve VPN Windows natif L3/L2 réelle, sans toucher à la production.

## État vérifié depuis les machines
- LAB SRV-01 : vSwitch KVP-SPEED8 = Private.
- VM contrôleur KVP-MANAGED-CTRL-LAB : Running, 198.18.10.1, 1 checkpoint.
- VM client KVP-SPEED8-CLIENT-20261110 : Running, 198.18.10.2 et 198.18.90.2, 1 checkpoint.
- VM passerelle KVP-NATIVE-WIN-GW-20261110 : Running, 198.18.90.1, 1 checkpoint.
- VM Linux KVP-SPEED8-SERVER-20261110 : Running, IP non remontée par Hyper-V, 1 checkpoint.
- Les quatre VM ont une pulsation Hyper-V OK.
- La tâche SRV-01 KVP-LAB-SignedCRL-Sync-20261111 est Ready, dernier résultat 0 à 00:15:06 CET. CRL base NextUpdate 19/11/2026 22:23 CET, delta NextUpdate 14/11/2026 22:23 CET.
- Expiration des deux certificats LAB selon la passation du 12/11 : 18/11/2026 vers 18:43 CET (à confirmer dans les invités).
- Politique de données Rust : dernier état observé = rev2 valide cryptographiquement mais expirée, client révoqué ; aucun artefact public rev3 approuvé n'est confirmé. La fixture rev7 n'est PAS une politique d'admission réelle.

## Références à lire
- docs/RESULTATS_SSL_TLS_20261114.md (dans le worktree cible).
- docs/QUALIFICATION_WSS_PROXY_20261114.md.
- lab/ssl-tls/Get-GuestPreflight.ps1.
- lab/ssl-tls/listeners-tcp443-example.json.
- docs/CLOTURE_PHASES_11_12_20261113.md et AGENTS.md.
- Mission antérieure : docs/MISSION_CODEX_PHASES_11_12_20261113.md (dans le dépôt principal).

## Exécution demandée
1. Confirmer branche, statut Git et versions exactes des binaires ; préserver tout changement non lié. QUIC reste gelé, sans suppressions ni développements actifs. Pas de repli automatique vers QUIC.
2. Débuter par une recette en lecture seule sur les invités autorisés : identifier VM/UUID, sockets TCP 443, services et certificats X.509. Utiliser le helper d'accès invité déjà approuvé sous son identité habituelle ; ne contourner aucun refus de connexion ou signataire. Le script Get-GuestPreflight.ps1 ne constitue pas un test E2E.
3. Vérifier les certificats LAB réels : chaîne SRV-22 AD CS, EKU, noms, clé privée utilisable sous service, CRL base/delta actuelles, comportement fail-closed sur expiration/révocation. Renouvellement seulement via la filière autorisée.
4. Vérifier l'état des listeners. Ne PAS appliquer aveuglément listeners-tcp443-example.json : son adresse 198.18.10.2 correspond historiquement au client, alors que le contrôleur est 198.18.10.1. Confirmer rôle, IP et conflit de port avant toute activation.
5. Obtenir une politique réseau signée approuvée uniquement par la filière autorisée, avec chaîne de provenance et historique de révocation. Si elle n'existe pas, ne pas essayer de signer autrement ; marquer l'admission positive BLOCKED et tester indépendamment les autres cas permis.
6. Une fois les prérequis et l'autorisation d'essai réunis, qualifier TCP 443 sur le LAB privé : connexion X.509 mTLS TLS 1.3, ALPN kermaria/3, KVP3, admission, IP tunnel et routes Windows, trafic IPv4 bidirectionnel depuis une interface Wintun effective. Capturer les compteurs, les identités et les versions de chaque côté.
7. Ajouter ensuite L2/Ethernet/hubs virtuels/ACL et tests de séparation inter-hubs. Pour NDIS natif, exiger un pilote signé et accepté sur Windows ; la phase 10 reste suspendue, sans test de signature alternatif ni changement de Secure Boot.
8. Qualifier l'arrêt/démarrage et Always On : coupure TCP, rétablissement, reprise après reboot, révisions concurrentes, nettoyage OS, bascule en état bloqué si nettoyage incertain. Vérifier que la console Web affiche l'état réellement observé.
9. Mesurer débit, RTT, retransmissions, CPU et latence en cas de pertes, avec plusieurs flux et grandes trames ; comparer au TCP direct sans prétendre que celui-ci mesure le VPN. Tester la congestion/TCP-over-TCP, la file d'attente et le backpressure.
10. WSS du canal de gestion n'est PAS WSS données VPN ; HTTP CONNECT et WSS VPN demandent développement et preuves distinctes. Ne pas revendiquer la traversée des proxys sur la seule présence de TCP 443. OpenVPN/SSTP restent des passerelles distinctes, non compatibles nativement avec Kermaria TLS.
11. HA : recette sur des nœuds LAB et témoin indépendants, quorum, fencing, pas de double propriétaire, trafic traversant la bascule. SRV-24/SRV-25 restent intouchés.
12. Livrer rapport horodaté et fichiers de preuve par gate : ce qui est PASS natif, PASS seulement en simulation, BLOCKED par politique, BLOCKED par signature pilote, non vérifié. Les phases 11/12 restent ouvertes tant que les parcours natifs complets ne passent pas.

## Restrictions strictes
Aucune modification de la production SRV-24/SRV-25, SoftEther, AD/GPO/VLAN, routes de production ni publication du port 443.
Aucun accès aux invités par contournement de DPAPI ou de refus d'identité.
Aucune restauration de checkpoint sans analyse/autorisation et mesure des effets.
Aucune modification de phase 10, des drivers NDIS non autorisés, ni du signataire Rust rev3.
Si l'autorisation de la campagne native LAB n'est pas confirmée, poursuivre exclusivement les précontrôles lecture seule et les tests de code indépendants.

## Critère de réussite final
Au-delà d'un handshake : listener TCP 443 réel, admission autorisée, pilote/adaptateur Windows utilisable, IP/route/DNS, trafic applicatif bidirectionnel, politique ACL, reprise, mesures fiables et aucune régression. Aucun PASS annoncé sans preuve associée.
