# SSL L3 Password · identité et session KVP4

11 décembre 2026. Lot source isolé, base `817db5bcb25a5d7db35f05872dca30d4397c0a34`. L’option B reste la cible approuvée le 3 décembre. [Décision](../../context/DECISIONS.md) · [Étude des contrats](ARBITRAGE-ROUTES.md)

Le moteur inclut déjà dans KVA4 le condensat du sujet authentifié, la génération de session, l’écho du nonce, la révision, le port, le VLAN, la MAC et l’expiration. Le parseur Windows vérifiait que le condensat était non nul puis le perdait, ainsi que l’écho du nonce. Le correctif conserve les deux valeurs dans l’admission KVP4 interne sans changer ses octets sur le réseau. Le chemin Wintun Password exige l’admission L3 du périmètre et de la révision du profil avant d’ouvrir l’adaptateur. Ses contrôles d’E/S exigent la continuité avec l’admission initiale. La preuve reste une assertion du serveur authentifié par TLS.

Le trafic reste borné à la paire IPv4 du profil. Le client ne sollicite pas le grant V1 certificat pour Password. Aucun préfixe tiers ni DNS n’est appliqué sur la seule foi de KVA4. Les formats existants, les autorités et les ancres sont inchangés.

## Vérification

- `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationTests.csproj -c Release` passe. Le test du chemin installé refuse un autre sujet, une autre génération, un autre nonce, une révision antérieure, une autre organisation, une admission L2 et une admission certificat. La fixture codec/pompe refuse une destination tierce en sortie et une source tierce en entrée, puis livre la trame du pair.
- `dotnet run --project shared/Kermaria.NetworkAccess.Tests/Kermaria.NetworkAccess.Tests.csproj -c Release` passe pour V1.
- Les fixtures du prototype V2 `e1ddaf30` ont été rejouées sur une archive isolée. Elles couvrent notamment les refus de signature, de sujet, de session, de révision, de préfixe et de DNS. Elles injectent leur clé et leur contexte. Le second contrôle du même document signé y réussit, ce qui confirme la limite connue sur le rejeu.
- La compilation de l’ancien harnais `lab/interop/tests/DualV3.csproj` échoue avec `CS0246` sur `LabFrameBatch` et `ILabBatchFrameEndpoint`. Les mêmes erreurs sont observées sur l’archive de la base sans le correctif. Aucune recette Windows native ni paquet produit dans ce lot.

## Condition d’intégration de l’option B

L’autorité V1 reçoit des demandes liées à des certificats ou à son propre contexte Windows. Elle ne reçoit pas une preuve de l’admission KVP4 encore vivante. Les objets de routes/DNS du routeur commercial sont actuellement liés au certificat. Avant de raccorder le prototype, il faut arrêter le canal qui lie l’émetteur existant aux droits administrés du sujet et à sa génération d’admission, ainsi que la fenêtre de retrait et le traitement d’une preuve d’état indisponible ou restaurée. L’accès à l’ancre déjà approuvée doit être démontré dans le client installé. La signature vérifiée sur une clé injectée en fixture ne remplit aucune de ces conditions.
