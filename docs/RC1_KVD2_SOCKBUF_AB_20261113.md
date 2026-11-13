# Kermaria VPN KVD2 — isolation native de iperf3 -w (13/11/2026)

**Périmètre :** LAB_ONLY, NDIS080 Windows A (192.0.2.10) et Windows B (192.0.2.11). Pilote 0.8.1.2 inchangé ; Driver Verifier actif, masque 0x001209bb ; service Windows A PID 8076 inchangé. Session unique : 566f2e4e-33d3-4c31-ab36-7e75d8f95422.

## Méthode et résultats

Trois mesures TCP descendantes, 60 secondes, un flux, même client, même serveur B 192.0.2.11:5202 (PID 5252). Seule la présence de l'option -w 65536 change.

| Essai | Option | sock_bufsize | sndbuf_actual / rcvbuf_actual | Débit |
|---|---|---:|---:|---:|
| A | -w 65536 | 65536 | 65536 / 65536 | **60,7457 Mbit/s** |
| B | sans -w | 0 | 65536 / 65536 | **91,8487 Mbit/s** |
| A2 | -w 65536 | 65536 | 65536 / 65536 | **62,4375 Mbit/s** |

Les trois JSON iperf3 confirment reverse=1, duration=60, blksize=131072, num_streams=1, aucun champ error. Le tunnel est resté Connected et le PID du service inchangé.

## Conclusion

**PASS sur l'effet de l'option iperf3 -w dans ce banc :** elle provoque une réduction reproductible du débit mesuré, proche de 30 Mbit/s. Sans -w, 91,85 Mbit/s, soit environ 3,9 % de moins que la référence historique d'un AUTRE essai (95,60 Mbit/s). Les anciennes mesures ne démontrent donc pas une régression du pilote d'environ 35-37 % à conditions identiques.

Le mécanisme exact de la différence malgré les buffers réels affichés identiques reste inconnu. Ne pas attribuer sans preuve la perte au datapath NDIS, aux vérifications PnP, aux fenêtres TCP ou à un défaut du pilote. Pour conclure sur la non-régression, exécuter une comparaison 0.8.1.1 vs 0.8.1.2 avec configuration iperf strictement identique, conditions homogènes et CPU mesuré sur les fenêtres de test effectives.

Des compteurs CPU cumulés sont archivés avant/après, mais leurs relevés n'épousent pas exactement les frontières temporelles iperf ; aucun pourcentage CPU comparable n'est revendiqué.

## Preuve et nettoyage

Archive ZIP issue de Windows A, 10 fichiers, transférée puis hachée sur RDC-07 :
lab/evidence/rc1-kvd2-sockbuf-ab-20261113/native-aba-sockbuf-evidence.zip

SHA-256 : D9D91043D0BB9F8CFCF04E59029963D02E68D5FDE77B49D1ACC17D3E4E2C1C69.

Le serveur iperf3 temporaire et sa règle entrante 5202 ont été retirés sur Windows B. Les VPN A et B sont restés Connected. Aucun code, service VPN, paramètre de sécurité, production HOME.BZH ou main n'a été modifié.