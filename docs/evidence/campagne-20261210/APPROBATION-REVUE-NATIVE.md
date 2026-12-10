# Approbation du coordinateur pour la revue native

Approbation du 10 décembre 2026 à 12 h 00 min 19 s, heure de Paris, au titre de la délégation DEV, LAB et RECETTE_INTERNE du propriétaire. Carver peut déposer uniquement les trois fichiers épinglés par banc et exécuter `--lab --review-closed-package-signer-rotation` sous LocalSystem. Le reçu attendu établit l’authentification des journaux, les empreintes des intentions et `applied=false`. Chaque placement reste une opération distincte dont le périmètre et le retour sont vérifiés sur le reçu réel.

| Banc | Opération | Expiration, heure de Paris | Fichier | SHA-256 |
|---|---|---|---|---|
| SRV2 | `b4b87faa245e4bdda7a8d50168477e30` | 12 h 52 min 49 s | attestation | `34AE74BDBEBE570142D990BCAC500FDDDF4A85628D9F41EF2D5032FEA2E36C7F` |
| SRV2 | `b4b87faa245e4bdda7a8d50168477e30` | 12 h 52 min 49 s | reçu chaud | `EF045D9912F404A9F90C941EEC670380E220FC40ACDFDBE4A7D9A70805BD1290` |
| SRV2 | `b4b87faa245e4bdda7a8d50168477e30` | 12 h 52 min 49 s | revue à froid | `8484C1D902F19B1312FBA7477765AE6930EB6CABE8DC6A7A21FF7B44C84BA354` |
| DEV2 | `fa14d5443cd1454f88abc5273ccf4435` | 12 h 44 min 58 s | attestation | `EA627C794C307E250C8CDB532363B1047E9A2BD8C4FACB22723BAD277524433C` |
| DEV2 | `fa14d5443cd1454f88abc5273ccf4435` | 12 h 44 min 58 s | reçu chaud | `9AFE0F9A6653C08C9B95FB3E278D3B505026415AEB2AFF8A6DF4B3CAE79C97CD` |
| DEV2 | `fa14d5443cd1454f88abc5273ccf4435` | 12 h 44 min 58 s | revue à froid | `754FAC12EA384005B2BAE0B7942402A8361D44DC6B51B0A3E47B6992EBC6A2B9` |

## Correction du 10 décembre après le refus DEV2

La première revue DEV2 a refusé la désérialisation du champ `$.operation` avant authentification. Le mainteneur traite le nom et l’argument CLI en format N et le champ Guid JSON en format D. Les attestations et décisions de revue corrigées modifient seulement ce champ. Les reçus chauds et échéances sont identiques. Les modèles stricts du patch `7820542CA7DA2EE859675C0F1E2BE1395BF87EBBF14E59FF0E12D383C611BB56` reproduisent le refus de l’original et acceptent les deux dossiers corrigés en .NET 10 sur RDC‑07. Le contrôle statique de correspondance des reçus chauds, des pins et des paires tient pour les deux bancs. La revue native reste nécessaire pour authentifier l’état réel.

Le coordinateur approuve les octets corrigés ci-dessous pour la revue native. DEV2 doit conserver les deux anciens fichiers par déplacement sans écrasement vers une archive protégée, avec vérification des empreintes. Le reçu chaud de DEV2 reste inchangé.

| Banc | Fichier | SHA-256 corrigé |
|---|---|---|
| SRV2 | attestation | `81F0E565F9C1656176D97BA7B2118892295EBB682E7B8DA5542AA27601A33B50` |
| SRV2 | reçu chaud | `EF045D9912F404A9F90C941EEC670380E220FC40ACDFDBE4A7D9A70805BD1290` |
| SRV2 | revue à froid | `9ABD7239A58A8942B2AE66627EC1B50FCFF311B58D3EA85EB9AC8D90F0C21761` |
| DEV2 | attestation | `696C23F9102C2261DA842725E95835C10437E2A209DB7BA43A04C39E6E1DB1EC` |
| DEV2 | reçu chaud | `9AFE0F9A6653C08C9B95FB3E278D3B505026415AEB2AFF8A6DF4B3CAE79C97CD` |
| DEV2 | revue à froid | `5712405C72DCFF220F1FD83CE9F3D02CCD28C6BAE2C8DD5EFE7CDE8E8F27E11D` |
