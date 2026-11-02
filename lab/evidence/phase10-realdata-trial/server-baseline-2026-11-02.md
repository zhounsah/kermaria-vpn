# État initial de KVP-P10-SERVER — 2 novembre 2026

Lecture seule par PowerShell Direct, VM `c31f4734-7a60-4851-8925-a4c70175a0e1` sur `KERMARIA-SRV-01`. Le dossier `C:\LAB_ONLY\KermariaVPN-Phase10\config` existe, sa DACL n'hérite pas, et il contient **zéro fichier**. Le binaire ancien `kvp-server-lab-1ef6260.exe` est présent avec SHA-256 `F03CE6DEF5C6EF25E8E2299971E564A011997F3E31F4CA5DAE1F9B5EC6E25BDC`, conforme à la [preuve de transfert](../phase10-native-server-build/1ef6260/guest-transfer.md).

Aucun processus `kvp-server*` n'est lancé. Les seules sockets UDP observées sur `198.18.10.1` et `198.18.20.1` appartiennent au PID 4, ports 137 et 138 ; aucune écoute QUIC Kermaria n'est constatée. Le binaire local plus récent et les essais sur loopback ne prouvent donc pas un serveur inter-VM.

Le [refus antérieur du transfert `ca.der`](../phase10-native-server-build/1ef6260/fixture-preflight.md) reste la limite de provisionnement. Aucun nouveau transfert n'a été tenté pendant ce contrôle. Toute campagne mTLS doit créer des certificats et une politique non expirés, employer un mécanisme de transfert explicitement autorisé, vérifier les empreintes dans chaque invité et préserver les clés hors Git.
