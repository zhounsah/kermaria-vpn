# MSI serveur 1.0.64 · recette interne

**Assemblé, signé et vérifié hors installation le 10 décembre 2026 sur RDC‑07. NO-GO production.** Le commit producteur est `505e3517cff0bb041f7b67b71e9e1829dff2aeeb`. La version 1.0.64 distingue ce candidat de la 1.0.62 installée et de la préparation 1.0.63 réservée au lot LAB IPsec. Le client de référence reste le MSI 1.0.20. [MSI signé](../../../Releases/Serveur/1.0.64/Recette-interne/Kermaria-VPN-Server-1.0.64-x64.msi) · [Reçu](msi-1.0.64-recu.json).

Le candidat inclut la garde de transit IPsec intégrée dans `e2a87cd8`, la transition du garde après arrêt attesté dans `505e3517`, le correctif trunk `737b10ec` et le refus des recherches AD incomplètes `1286b77a`. Le MSI 1.0.62 et ses preuves antérieures sont conservés.

| Contrôle | Verdict et portée |
|---|---|
| Build | Builder serveur standard, WiX, Rust GNU Windows et .NET 10 sur sources Git épinglées. Base signée `618d912a`, cinq intrants IPsec conformes au reçu. |
| Test de garde | 50 transitions et reprises locales, tests de remplacement du garde, API avec validateur injecté et sous-réseaux. Build Release sans avertissement ni erreur. |
| Démon natif | Reconstruction strongSwan 6.1.0 et patch WFP traçables. Contrat `owned_tunnel_provider` relu dans l’exécutable embarqué et signé. L’ancien 72B9C555…E132C a échoué au contrôle d’assemblage hors installation. |
| Empreinte du MSI | `B4FBBEAA72FFD18EE32528067BB0FF39B2B9AF58ABBF0960C47C8AA7B5D69810`, 292716544 octets. |
| Signatures | Authenticode Valid, CMS détaché vérifié. Chaîne Online / ExcludeRoot / NoFlag sous l’identité opérateur. Signature interne sans horodatage. |
| Extraction | 2 394 associations ID, chemin installé et SHA-256 conformes, dont les deux fichiers de manifeste. [Reçu complet](msi-1.0.64-extraction-verification.json.gz). |
| Contenu et maintenance | Audit interne après signature sans constat, avec exemption strictement bornée aux éléments du signataire vérifié. Le binaire de maintenance extrait du flux Binary correspond à celui audité. Les tables Windows Installer des ACL passent en lecture seule. [Contenu](msi-1.0.64-server-signed-internal-audit.json.gz) · [Maintenance](msi-1.0.64-server-maintenance-internal-audit.json.gz) · [Tables](msi-1.0.64-msi-permissions.json.gz). |

Sur MSI-FRESH hors réseau, mise à niveau 1.0.54 → 1.0.64 code 0. Le MSI exact et le binaire de gestion installé passent la chaîne avec révocation sous LocalSystem. Après démarrage explicite de la gestion, l’API confirme par HTTP 200 l’état neutre et l’admission fermée. Retour Hyper‑V à 1.0.54 vérifié. Secure Boot et TPM actifs, HVCI inactif. [Recette du MSI installé](../qualification-infra-20261210/MSI-SERVEUR-1064.md). La recette IPsec doit observer les SA, le trafic, le renouvellement, les refus WFP et le maintien du refus pendant la transition entre deux configurations et après arrêt brutal. Vérifier la fermeture du banc avant tout transfert IPv4. La preuve du rollback MSI de la 1.0.62 s’applique à son essai daté. Le fonctionnement avec HVCI actif et le verdict de production de 1.0.64 restent ouverts.

Le complément P2 `a6b0c92c` vérifie les mêmes octets. Sur Windows Server 2025 isolé, le MSI 1.0.64 réussit l’installation vierge, la mise à niveau 1.0.54, la réparation et la désinstallation avec code 0. L’annulation contrôlée retourne 1602 et Windows Installer restaure 1.0.54, la gestion et les trois empreintes relevées. Secure Boot et TPM actifs, HVCI inactif. Vérifier HVCI actif, le rollback sur un serveur provisionné avec droits et révocations, et l’interruption brutale de l’hôte. Le checkpoint de preuve du cycle est conservé et le banc est revenu à l’arrêt à 13 h 48 min 59 s, heure de Paris. [Reçus du cycle exact](../qualification-infra-20261210/MSI-SERVEUR-1064.md).
