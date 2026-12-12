# SSTP P1 — projection PPP et EAP

12 décembre 2026, Windows x64, SDK .NET 10.0.405. Suite de `7716b5e5`.
Le lecteur natif `RasGetProjectionInfoEx` existait déjà et reçoit le handle du
cycle ; il est étendu, sans publication d'un nouveau point de dial.

## Données et conditions

La structure PPP fournit les protocoles d'authentification client et serveur,
leurs données CHAP lorsqu'applicables, les types EAP uniquement pour la direction
où EAP est indiqué, l'erreur IPv4 et ses adresses lorsqu'elle est nulle,
l'erreur IPv6, l'erreur CCP et les flags multilink. Le nom `ClientUsesEap`
décrit le champ de projection et ne garantit ni identité ni méthode interne
éventuelle. L'adresse distante nulle reste absente. La taille exacte, la version
et le discriminant PPP sont contrôlés ; une erreur de l'API, une taille
divergente ou un type EAP serveur déclaré mais nul ne produit pas de projection
valide. Aucune nouvelle tentative n'est déclenchée sur erreur de buffer.

Le candidat interne exige toujours l'EAP client de type approuvé, une adresse
IPv4 privée et la preuve séparée de transport, routes et droits ; la projection
complète est comparée pendant la vérification et la supervision. IPv6 et CCP
restent des observations et ne remplacent pas une politique IPv6/DNS ni la
validation TLS. L'entrée publique et la capacité native restent désactivées.

## Vérifications

- `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -- --dial-fixtures` : 47 tests, code 0. Les doubles couvrent l'initialisation et le handle, erreurs API, tailles, discriminants et version, EAP client/serveur, CHAP, adresses, redaction et dérives.
- Même projet avec `--dial-native` : 3 tests, code 0. `RasGetProjectionInfoEx` et le statut avec handle nul ont retourné `ERROR_INVALID_HANDLE` (6) ; la porte native a refusé le lancement. Aucun handle valide ni EAP négocié n'a été testé.
- Même projet avec `--fixtures` et `--route-fixtures` : 17 et 18 tests, code 0.
- `dotnet run --project windows/client/Kermaria.Sstp/Tests/Kermaria.Sstp.SupervisionTests.csproj` : 30 scénarios sur doubles, code 0.
- La fixture contrôle la taille 100 octets et les offsets x64 des champs PPP
  générés par CsWin32 contre les champs du SDK. Aucun programme C compilé avec
  le SDK Microsoft local n'a été disponible : cette comparaison ABI reste à
  effectuer en recette. Aucun dial, tunnel ou changement réseau/service.

## Transport et sources

La [projection Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-ras_projection_info)
discrimine PPP et IKEv2, pas SSTP parmi les transports PPP. La stratégie
`VS_SstpOnly` est une configuration de l'entrée, pas une observation prouvant
le transport effectivement utilisé. Les structures `RASCONN`/`RASCONNSTATUS`
exposent noms/types de périphériques, mais aucun discriminant documenté ici ne
prouve SSTP sur le handle ; aucun nom n'est promu en preuve. La preuve séparée
de `ISessionEvidence` reste donc indisponible en production.

[RasGetProjectionInfoEx](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetprojectioninfoex)
documente le handle et la taille ainsi que les erreurs de projection.
[RASPPP_PROJECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-rasppp_projection_info)
documente les champs EAP et PPP ; sa description textuelle des adresses comme
chaînes est contradictoire avec le [ras.h publié par Microsoft](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/Ras.h),
qui définit `RASIPV4ADDR` comme `struct in_addr`. Le lecteur utilise les octets
du binding CsWin32. L'observation d'une session valide et la comparaison ABI
SDK sont nécessaires avant toute qualification native.
