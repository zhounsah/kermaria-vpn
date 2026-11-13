# Contrôle en lecture seule du laboratoire Windows — 2 novembre 2026

Commande exécutée depuis le worktree `lab/p10-realdata-trial-01` :

```powershell
pwsh -NoProfile -File scripts/Phase10-Inspect-PrivateLab.ps1 -Guests
pwsh -NoProfile -File scripts/Phase10-Test-ControlPlane.ps1
```

Le second script a l'empreinte SHA-256 `80EA20AEC16F7CD2346ED8DB54E50DE749EFD5F7A83E3CE44B2C9C7F432D6025` au moment du contrôle. Les deux commandes ont retourné le code 0. Le test global a émis `HOST_PRIVATE_TOPOLOGY_PASS`, puis `CONTROL_PLANE_OK` à `2026-11-02T11:01:08.4431427Z`.

Le relevé Hyper-V confirme trois VM démarrées, avec les UUID attendus : A `d581af1b-7270-4374-a5db-fe4f71283374`, B `6ccfd791-95fb-407e-8836-0f16d4f20d7e`, serveur `c31f4734-7a60-4851-8925-a4c70175a0e1`. Les deux commutateurs portent les UUID prévus, sont `Private`, et présentent exactement quatre ports invités, aucun port ManagementOS. A et B ont chacun un seul port de contrôle, sur des commutateurs différents ; le serveur en a un sur chacun.

Dans les invités, A porte `198.18.10.2/24`, B `198.18.20.2/24`, le serveur `198.18.10.1/24` et `198.18.20.1/24`. Chaque paire client/serveur a répondu au test ICMP de contrôle. Les interfaces de contrôle ont `ForwardingDisabled=true` et les invités n'ont aucune route par défaut ni appartenance à un domaine. A garde l'ancien miniport `Kermaria VPN Ethernet LAB_ONLY` à l'état `Disconnected` ; B n'a pas de miniport Kermaria. Secure Boot est Off sur A et On sur B et le serveur ; les trois ont un vTPM.

Ce passage n'a pas relancé les pings directs A↔B. La topologie et les routes observées n'offrent pas de chemin IP direct ; les pings directs négatifs restent attestés par le [contrôle du 1er novembre](control-plane-2026-11-01.md). Aucun échange QUIC inter-VM, lien NDIS `Connected`, ARP ou ICMP sur interface VPN n'a été observé par ces commandes.
