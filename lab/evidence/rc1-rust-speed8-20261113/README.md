# Preuves RC1 Rust / Speed8 — 13 novembre 2026

Verdict complet : **PARTIAL**. Moteur Rust + administration Web + service Windows
0.8.4 : trafic bidirectionnel et révocation signée réellement observés. Aucun
bouton WPF n’a été exercé dans cette campagne, faute de session Windows ouverte.

- [Rapport](../../../docs/RC1_RUST_SPEED8_RESULTATS_20261113.md).
- `final-traffic-*-a6.json` : ICMP, TCP 32 Kio/hash, UDP 8/8 sur les deux VM.
- `web-native/` : captures et réponses de demande 201 puis confirmation 200.
- `policies/` : politiques et signatures publiques, certificats/CRL publics ; aucune clé privée.
- `revoked-*.json`, `policy-persistence.json` : refus et persistance après redémarrage.
- `rc1-quic.pcapng`, `capture.json` : 529 enregistrements du transport privé.
- `rollback-final.json` : retour arrière des binaires, configuration et réseau.
- `checks/` : tests de contrats, builds, formatage et échec Clippy explicitement conservé.
- `staging-acl-fixed.json`, `staging-acl-native-test.json` : défaut de permissions corrigé.
  L’essai 1 public a révélé la réinitialisation d’héritage par Copy-Item ; le
  conteneur protégé du second essai ferme ce défaut. Les accès antérieurs à
  l’archive initiale n’ont pas été audités ; les jetons runtime ont été remplacés.
- `cleanup-*.json` : commandes de nettoyage rejetées avant lancement ; aucun espace libéré revendiqué.
- `source-manifest.json` : blobs Git du point fonctionnel natif `17c59ab0`.
- `source-changes-final-manifest.json` : octets finaux des correctifs et scripts.
- `binary-manifest.json` : binaires natifs conservés localement, sans nouveau MSI.

Vérification hors ligne, sans modifier le banc :

```powershell
python lab/rc1-rust-speed8/verify_evidence.py
```

Les valeurs `Connected` de la sonde IPC sont identifiées `native_service_ipc_not_wpf`.
Elles ne valent pas une recette visuelle WPF. Les captures 2D du Web ne remplacent
pas les états moteur et le trafic, également présents. La référence 0.8.4 et les
identités TLS existantes sont conservées ; la campagne et ses secrets HMAC ne
sont pas à réutiliser sans nouvelle procédure de provisionnement avec ancrage de
la révision révoquée. Ne jamais effacer le journal pour rouvrir une démonstration.
