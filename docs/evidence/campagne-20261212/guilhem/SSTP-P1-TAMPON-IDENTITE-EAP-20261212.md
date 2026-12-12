# SSTP P1 — traitement borné du tampon d'identité EAP

12 décembre 2026 ; Windows x64, SDK .NET 10.0.405. Suite de `30eba987`.
Travail limité au module client SSTP, à ses tests et à cette preuve. Aucun
appel à un service réel, aucune lecture de credentials, aucun dial.

## Tranche livrée

Le nouveau `EapUserIdentityMaterial.TryCopy` traite uniquement un tampon dont
l'appelant connaît **indépendamment** toute la longueur. Il utilise les offsets
du binding CsWin32 `RASEAPUSERIDENTITYW` : nom UTF-16LE terminé par NUL,
longueur et données EAP intégrées. Il compare le nom explicitement attendu,
sans normalisation ni fallback, refuse les contrôles/surrogates, les longueurs
nulles ou supérieures à 65 536 octets et les tampons tronqués. La copie de
données opaques est effacée par `Dispose` ; l'appelant reste responsable de
l'effacement de son propre tampon. Utilisation et libération doivent être
sérialisées. Les résultats sont masqués dans `ToString`.

Le traitement ne vérifie ni signature ni provenance et n'émet aucune capacité
de dial. Il n'est pas raccordé à l'Agent ou au stage signé et ne démontre ni
l'authentification du principal ni la méthode effectivement négociée. Une
comparaison du nom EAP préparé au nom attendu n'est pas une preuve d'identité
authentifiée côté serveur.

## Pourquoi aucune lecture Windows ici

Microsoft indique que [RasGetEapUserIdentityW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgeteapuseridentityw)
utilise les données de l'utilisateur courant et appelle le fournisseur EAP.
`RASEAPF_NonInteractive` interdit l'interface graphique mais ne démontre pas à
lui seul l'absence de credentials ambiants. L'API retourne un pointeur à
libérer avec [RasFreeEapUserIdentityW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasfreeeapuseridentityw),
sans longueur totale d'allocation distincte dans sa signature. Le parseur livré
ne doit donc pas recevoir un pointeur converti en span en déduisant simplement
sa taille du champ non vérifié `dwSizeofEapInfo`.

Avant intégration, définir et qualifier la confiance dans le fournisseur EAP,
la taille réellement accessible du résultat, le contexte utilisateur, la durée
de vie et la mise à zéro du tampon natif, la configuration EAP effectivement
consommée et la correspondance avec le stage signé. Les erreurs `INTERACTIVE`
et `INVALID_FUNCTION_FOR_ENTRY` doivent rester des refus pour ce chemin tant
qu'aucun autre contrat sûr n'est qualifié. Aucun import de ces fonctions n'est
ajouté ; le test d'allowlist d'imports existant reste actif.

## Vérification

- `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -- --dial-fixtures` : 48 tests, code 0. La fixture exerce offsets x64 516/520, identité exacte, NUL, caractères invalides, troncatures, longueurs limites, conservation de la source et effacement de la copie.
- Même projet avec `--fixtures` : 17 tests, code 0 ; avec `--route-fixtures` : 18 tests, code 0.
- `dotnet run --project windows/client/Kermaria.Sstp/Tests/Kermaria.Sstp.SupervisionTests.csproj` : 30 scénarios, code 0.

Les offsets proviennent du binding généré et correspondent aux champs du
[ras.h Microsoft](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/Ras.h).
Le SDK C Microsoft n'étant pas installé dans ce worktree, aucune comparaison
ABI contre un programme C natif n'est revendiquée.
