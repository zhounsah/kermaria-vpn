# SpeedTest TCP des trois protocoles natifs — 10 novembre 2026

**Mesures réelles achevées, sortie du banc zéro.** Windows Server 2025 Standard x64 (VM QEMU/KVM, 2 vCPU, 4 Gio) vers une passerelle Linux dans le même espace réseau privé. Aucun accès Internet ni changement HOME.BZH.

## Débit utile reçu

Un seul flux TCP, blocs de 256 Kio issus d’un tampon aléatoire sans compression. Trois répétitions de 15 secondes dans chaque sens, après deux secondes d’échauffement exclues. La valeur retenue est la médiane des trois débits reçus ; les bornes sont le minimum et le maximum des trois répétitions. Mbit/s décimaux, hors octets de framing du banc et hors surcoût TCP/IP/VPN.

| Chemin | Client → serveur, médiane | Min–max | Serveur → client, médiane | Min–max | CPU VM médian %, aller / retour |
|---|---:|---:|---:|---:|---:|---:|
| WireGuard | 254.30 | 250.34–263.22 | 678.85 | 556.07–682.74 | 82.2 / 98.2 |
| IKEv2 | 95.65 | 95.18–103.84 | 165.84 | 151.96–170.11 | 61.7 / 88.0 |
| L2TP/IPsec | 54.06 | 51.97–54.46 | 97.11 | 96.96–98.43 | 90.8 / 95.4 |
| Sans VPN (référence virtuelle) | 6376.53 | 6320.48–7143.64 | 405.73 | 325.89–1782.70 | 64.8 / 92.2 |

## Portée des résultats

Ces chiffres décrivent ce banc local, avec la pile native Windows et la supervision Kermaria actives. Ils ne sont ni des débits WAN, ni des plafonds théoriques des protocoles, ni une mesure du client installé en production. Les liaisons utilisent une carte virtuelle e1000e et un TAP privé ; aucun bridge physique, NAT ou route par défaut ne relie le banc à HOME.BZH.

La référence sans VPN est fortement variable dans le sens serveur → client (325.89 à 1782.70 Mbit/s) et la VM y est très chargée. Plusieurs transferts VPN en réception atteignent également environ 90–99 % de CPU VM. Il n’est donc pas valide de calculer un surcoût de chiffrement ou un pourcentage d’efficacité à partir de cette seule référence, ni de conclure que le tunnel est intrinsèquement plus rapide que le clair. WireGuard est le plus rapide des trois sur les médianes de cette campagne ; l’environnement virtuel et sa charge limitent la généralisation.

La latence préalable est relevée par dix sondes ICMP par chemin : les valeurs égales à zéro reflètent la résolution à la milliseconde de l’API, pas une latence physique nulle. Les retransmissions TCP, pertes UDP et jitter ne sont pas mesurés. Les volumes émis/reçus et les confirmations de comptabilité concordent ; aucune erreur applicative de transfert n’a été observée sur la campagne retenue.

## Contrôle du chemin et des volumes

Le lanceur n’exécute le débit natif qu’après la négociation, la sonde et l’autorisation de session réelles. Chaque socket est lié à l’adresse locale du tunnel ; le serveur écoute sur l’adresse privée du pair et n’accepte que le client associé. Les règles de passerelle vérifient l’interface WireGuard/PPP ou la politique IPsec pour IKEv2. Les contrôles d’identité, de droit signé, de projection et de routage continuent pendant les mesures.

Chaque échange reçoit un UUID, un sens, une durée et un numéro de répétition. Le récepteur compte les seuls octets utiles, puis les deux extrémités confirment le même volume et le même nombre de blocs. Le validateur recalcule les débits, exige les 24 mesures utiles et les huit échauffements, et corrèle les 32 enregistrements des deux machines. Les durées sont des compteurs monotones propres à chaque extrémité ; aucune synchronisation d’horloge n’est nécessaire au calcul.

## Preuves

- [Résumé calculé et échantillons](summary.json).
- [Capture série du client](client-serial.jsonl).
- [Comptages de la passerelle et comparaison du réseau hôte](gateway.json).
- [Contrôle Windows après fermeture](windows-final-inspection.json) : zéro route de pair et zéro carte native active.
- [Empreintes publiques des binaires](public-binaries.json), source du banc `085016d8f7264343ccac3f1873cdd972015afddd`.

Les contrôles locaux de framing/comptabilité ont passé les deux sens et les refus de trames tronquées ou surdimensionnées. La compilation du lanceur a réussi sans erreur ni avertissement. Le premier lancement a échoué avant les transferts à cause d’un chemin de journal mal formé ; il n’est pas inclus dans les résultats ci-dessus. Le défaut a été corrigé avant la campagne retenue. Les moteurs VPN n’ont pas été modifiés pour obtenir ces valeurs.

## Recalcul

```powershell
python -X utf8 lab/native-protocols/summarize_speedtest.py `
  --client lab/evidence/native-speedtest-20261110/client-serial.jsonl `
  --gateway lab/evidence/native-speedtest-20261110/gateway.json `
  --output lab/evidence/native-speedtest-20261110/summary.json
```

Le lanceur ajoute les mesures lorsque le média de laboratoire signé contient `speedTest: {seconds: 15, repetitions: 3, warmupSeconds: 2}`. La passerelle doit être lancée avec `--speedtest`. Cette option n’ajoute que des listeners/règles au réseau de laboratoire identifié et ne change pas le mode des moteurs livrés.
