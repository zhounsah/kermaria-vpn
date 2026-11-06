# Preuves natives Rust Windows — LAB_ONLY

Ces relevés proviennent des deux VM DEV privées réelles, sous OpenVPN Community
2.7.8-I002 installé. Les objets de transport PowerShell ont été débarrassés de
leurs métadonnées de remoting ; aucun résultat manquant n'a été remplacé.
Les comptes, clés privées et logs bruts ne sont pas exportés. `Admission`
contient uniquement grants publics encodés, signatures et ancre fixture publique.

Lire le [rapport et les limites](../../WINDOWS_RUST_TUNNEL_LAB_20261106.md).

| Fichier | Interprétation |
|---|---|
| `native-badsig-01.json` | Refus natif de signature altérée, aucun tunnel |
| `native-positive-02.json` | Refus WPF avant release ; aucun trafic acquis |
| `native-positive-03.json` | Release des deux côtés, GUID minuscules, aucun trafic acquis |
| `native-positive-04.json` | TAP ouverts, collecte interrompue ; résidu serveur explicitement signalé |
| `residual-restored-04.json` | Retrait de l'adresse exacte et des nouvelles clés, baseline retrouvé |
| `native-positive-05.json` | Vrai TLS/TUN/ICMP 3/3 chaque sens ; ancienne commande stop CRLF refusée |
| `native-positive-06.json` | Vrai TLS/TUN/ICMP 3/3 chaque sens, codes Rust 0, stop et rejeu natifs |
| `native-expiry-07.json` | Binaire final, vrai trafic 3/3, délai de qualification 30 s ; expiration signée non prouvée par cet essai |
| `native-expiry-08.json` | Bail court distinct de 15 s, contrôle d'expiration avant qualification 30 s |
| `expiry-runtime-timing-08.json` | Fins SIGTERM natives à la seconde de l'expiration signée sur Server, une seconde avant sur WPF ; marqueur explicite Rust absent |

Le vérificateur utilise `cryptography` déjà disponible pour valider les
signatures Ed25519, contrôle les comparaisons natives et conserve les échecs.
Il ne fournit aucune attestation indépendante de l'origine des snapshots ni
d'une autorité Kermaria. Exécution hors ligne :

```powershell
python crates/kvp-openvpn/evidence/windows-rust-tunnel-20261106/verify_evidence.py
```

`verification.json` expose aussi la limite réelle : marqueur combiné Rust
non acquis, qualification durable/produit fermée. Les empreintes de binaires
par essai empêchent d'attribuer les anciens résultats à une version différente.
Un code PowerShell zéro, un `state` backend ou un cache de log ne suffit pas
à affirmer `Connected` Kermaria.
