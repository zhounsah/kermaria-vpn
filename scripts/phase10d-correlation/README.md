# Corrélation de trames — préparation LAB_ONLY hors VM

`evaluate.py` examine un relevé JSON normalisé fourni localement. Il ne collecte rien et ne lance aucun service, IOCTL ou test réseau. Python 3.9 ou ultérieur suffit :

```powershell
python -m unittest discover -s scripts/phase10d-correlation -p 'test_*.py' -v
python scripts/phase10d-correlation/evaluate.py scripts/phase10d-correlation/example-non-prouve.json
```

L'exemple est synthétique et incomplet. Le résultat est `NON PROUVÉ` et le code de sortie 2 indique qu'aucune preuve ne peut être acceptée automatiquement. Une erreur de lecture ou de schéma rend 1. Le programme ne rend jamais `PASS`, y compris pour un relevé complet déclaré `real` : la déclaration, les références et les empreintes ne sont pas authentifiées par l'outil.

## Contrat d'entrée

Le schéma est `kvp.phase10d.correlation.v1`, avec `run_id` et `events`. Chaque événement contient `stage`, `role`, `host`, `session`, `epoch`, `organization`, `hub`, `port`, `vlan`, `timestamp` ISO 8601 avec fuseau, `bytes`, `sha256`, `kind` (`real` ou `synthetic`) et `evidence_ref`. Les identifiants sont des alias sans secrets limités à 128 caractères alphanumériques, point, tiret, souligné ou deux-points. Les références désignent des pièces externes ; elles ne sont ni ouvertes ni vérifiées. Ne pas inclure de charge Ethernet, secret, certificat privé ou identité sensible dans le relevé.

| Étape normalisée | Rôle | Observation à établir |
| --- | --- | --- |
| `windows_tx` | source | émission par la pile Windows sur le miniport visé |
| `tx_pull` | source | retrait effectif du pilote par le service |
| `quic_write` | source | écriture locale QUIC par le service |
| `relay` | relay | traitement local du serveur vers le port cible |
| `peer_quic_read` | destination | lecture QUIC locale du service pair |
| `rx_push` | destination | remise locale au pilote par le service pair |
| `ndis_indication` | destination | indication réelle NDIS au système |
| `windows_rx` | destination | réception par la pile Windows sur le miniport visé |

Une trame à la fois et un seul événement par étape sont acceptés. Le SHA-256 et la longueur doivent coïncider, ainsi que l'organisation et le hub. L'identité `(host, session, epoch, port, vlan)` doit être cohérente dans chaque rôle ; ces tuples peuvent différer entre source, relais et destination. L'ordre est vérifié seulement au sein d'un rôle : les horloges de machines distinctes ne sont pas supposées synchronisées. Les preuves doivent aussi établir les associations de sessions et le chemin de transfert entre rôles ; le seul SHA-256 ne distingue pas deux trames identiques ni une relecture. La correspondance VLAN, les MAC, la politique signée, mTLS et les contrôles d'admission exigent leur propre examen : aucun de ces points n'est validé par cet outil.

## Correspondance et données manquantes

Les traces existantes du service incluent SHA-256, taille, session, génération, epoch et admission pour des étapes **locales**, avec un plafond de 256 par session. Leur horodatage et leur origine doivent être conservés avec le journal Windows. Le serveur émet sous opt-in `KVPN_LAB_FRAME_TRACE=LAB_ONLY` les événements `quic_read_local` et `delivery_queued_local`, avec SHA-256, session, port, organisation, hub et horodatage, plafond 256 par processus. La mise en file ne prouve pas la réception par le pair. Le serveur ne fournit pas l'epoch de pilote, ni automatiquement une association d'epochs des clients : ne pas inventer cette valeur. Les champs normalisés non présents exigent des pièces distinctes et une justification traçable. Les preuves effectives d'émission Windows, d'indication NDIS et de réception Windows ne sont pas apportées ici.

Les empreintes peuvent identifier des trames répétées : conserver les relevés dans le périmètre LAB_ONLY avec des accès limités. Les captures sont bornées ; un événement absent peut être dû à la limite ou à une perte de journal. Ce résultat n'infère pas à lui seul la cause de l'absence.
