# SSTP P1 — plage du type EAP signé

12 décembre 2026 ; Windows x64, SDK .NET 10.0.405 ; parent `03841d3e`.
Le validateur du stage SSTP candidat exige `1 <= SstpEap.TypeId <= 255`.
Le champ EAP Type est un octet selon la [RFC 3748, section 4.1](https://www.rfc-editor.org/rfc/rfc3748#section-4.1).
Le passage du contrôle de plage ne signifie pas que chaque valeur est une
méthode d'authentification utilisable ou prise en charge : le contrôle de
politique, la configuration et la négociation restent nécessaires.

Commande : `dotnet run --project windows/client/Kermaria.ManagedNative.Tests/Kermaria.ManagedNative.Tests.csproj`.
Avant correction, un stage candidat signé de type 256 était accepté et la
régression terminait en erreur « Cas négatif accepté ». Après correction :
**140 assertions**, code 0, dont acceptation par le contrôle de plage de 1 et
255 et refus de 0, 256 et `uint.MaxValue`. Ces cas traversent la vérification
des enveloppes signées sur fixtures. Aucun service réel, dial ou changement
réseau n'a été exécuté ; SSTP reste indisponible et le parcours reste bloqué.
