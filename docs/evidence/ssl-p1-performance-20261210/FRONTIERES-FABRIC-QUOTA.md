# P1 SSL · débit TLS local et quota d’entrée du pont

Essais du 10 décembre 2026, 22 h 40 Paris, sur RDC-07. Source `dc6ae270f5abcb42f1470d7a41a512f1a979af2d` avec deux tests ciblés. Le blob transport `a752e5ab9b801c678c68e5f0a5e91ec91fd565eb` est inchangé. Le candidat rejeté `d89ac16f` est absent de la provenance. Aucun binaire déployé. L’unique transport exercé est TLS/TCP sur `127.0.0.1`, avec mTLS et la politique signée de la fixture existante. Le test du quota n’ouvre aucun socket.

## Quota du pont après capture

La fixture passe par la vérification de politique puis par le constructeur du fabric commercial. À horloge contrôlée, le port physique remet **1 000 trames** de 1 514 octets au client dans la fenêtre. La trame 1 001 renvoie `RateLimited`, le compteur augmente de 1 et l’envoi redevient possible à la fenêtre suivante. Sur ce même fabric, le port client qui possède un quota unicast explicite de 10 000 trames/s remet 1 001 trames unicast au pont dans une fenêtre.

Le constructeur du port physique hérite du quota ordinaire de **1 000 trames par fenêtre d’une seconde**. Le quota unicast du binding client s’applique au port client. Pour 1 500 octets de charge Ethernet par trame, cette limite représente **12,0 Mbit/s de charge Ethernet soutenue** à l’entrée du pont. Le débit TCP applicatif dépend aussi des en-têtes et de la composition du trafic. Ce refus intervient après la capture et avant la mise en file de la session. Le moteur actuel émet `frame_refused` pour ce refus et pour d’autres refus du switch. On ne peut donc pas attribuer les pertes des mesures A/B/A au quota à partir de cet événement seul.

## Mesures comparables après la frontière de capture

Chaque cellule a été répétée trois fois. Les deux récepteurs vérifient la séquence, les octets et le SHA-256 de la charge reçue. Le débit est calculé séparément à la fin de chaque réception. Les chiffres ci-dessous couvrent la file de session, le fabric et le transport TLS local, sous la charge des fixtures.

| Charge par sens | Envol maximal par sens | A→B Mbit/s | B→A Mbit/s |
| --- | ---: | ---: | ---: |
| 1 Mio | 1 trame | 33,45–56,05 | 33,45–56,05 |
| 1 Mio | 4 trames | 61,02–74,07 | 61,00–74,04 |
| 4 Mio | 4 trames toutes les 5 ms | 9,59–9,60 | 9,59–9,60 |

Le premier essai exploratoire, sans réinitialisation de la fenêtre entre deux volumes de 1 Mio, a rencontré `frame_refused` puis un délai dépassé. La fixture rejouable attend une fenêtre fraîche entre les cellules et cadence le volume de 4 Mio à 800 trames/s au plus. Les trois rejeux livrent tous les octets attendus. Les résultats des 4 Mio décrivent la charge cadencée.

Les témoins ne reproduisent pas l’asymétrie du banc. Ils délimitent un second facteur possible sur le retour après correction de la coalescence. La recette physique reste bloquée hors SRV-25. Carver confirme l’absence de trajet L2 complet attribué et admis. Sur SRV2, l’ancienne unité est échue, la revue du remplacement a été refusée à `CreateProcess` et la politique r3 de référence a expiré. Aucun changement de Npcap, des offloads ou de la configuration de SRV-25.

```powershell
cargo +stable-x86_64-pc-windows-gnu test --locked --offline -p kvp-server --lib --test ssl_tls_fabric p1_ -- --nocapture
```

[Journal des trois rejeux](fixture-debit-et-quota-20261210.txt) · SHA-256 Windows CRLF `9B5A638DBA0D3FBE575B469F3799D784B4173963A23D643064E3ABDD2429EAE6` · SHA-256 Git LF `C4B523BDDCC131AAF81ADCFEA26B9045DB7E290F42BBD12CAADE8141D15D9492`

## Compteur de rejets hors limite

Le 11 décembre, le moteur compte séparément les indications que le pont classait déjà `Oversized`. L’état de pont renvoie `oversizedCaptureRejections` en chaîne décimale, à côté des trames capturées et injectées et avec la même révision de référence. Sur une même révision, le delta entre deux relevés permet d’isoler ces rejets du quota du fabric. Ce compteur couvre le contrôle de taille du pont, dont le refus d’une indication longue dépourvue d’un tag valide sur un trunk. La seule valeur du compteur ne permet pas d’attribuer un rejet au RSC.

La lecture passe sur un compteur valant le maximum de `u64`, et l’API refuse le dépassement. Un moteur ancien qui omet le champ conserve un statut lisible. Les 83 tests Rust, les 109 contrôles du composant commercial, la compilation Web et le scénario navigateur du pont passent. Le scénario navigateur observe le nouveau libellé et une valeur synthétique après actualisation. La recette Npcap avec trafic natif et la mesure A/B restent ouvertes.
