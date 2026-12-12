# WireGuard : observation réseau gérée — 12 décembre 2026

Base : `65610a538dbc7a283a2f7b36c0a36b0e427e74ec`. Poste Windows de développement, SDK .NET 10.0.405. Aucune opération réseau ou pilote effectuée pour ce lot.

## Changement et portée

Lors de chaque observation de session WireGuard utilisant le réseau géré, la session vérifie l'identité de son interface, l'adresse IPv4 et toutes les routes détenues avant puis après la lecture du pilote. Un écart ou une lecture impossible provoque une erreur et non une observation positive. Le contrôle utilise les attributs déjà employés pour le retour arrière ; une route supprimée puis recréée à l'identique reste indiscernable (ABA), et les lectures successives ne constituent pas une transaction atomique. Un callback réseau extérieur au moteur géré ne bénéficie pas de cette vérification. La lecture des routes ne prouve ni le meilleur chemin effectivement sélectionné, ni le trafic.

## Vérifications locales

- `dotnet run --project windows/client/Kermaria.NativeWireGuard.Tests/Kermaria.NativeWireGuard.Tests.csproj -c Release` : sortie « Tests ABI, préfixes et observation réussis. » ; fixtures interface modifiée, adresse absente, route modifiée et bail fermé, sans effet réseau.
- `dotnet run --project windows/server/Kermaria.NativeGateway.WireGuard/Tests/WireGuardBackend.Tests.csproj -c Release` : 14 contrôles PASS ; sessions et NAT simulés, dérivation de clé indépendante dans la fixture.
- `dotnet build windows/server/Kermaria.NativeGateway.WireGuard/Kermaria.NativeGateway.WireGuard.csproj -c Release --no-restore` : 0 erreur, 0 avertissement.
- `git diff --check` : code 0.

Ces tests ne chargent pas WireGuardNT et ne prouvent pas le chemin Host, un handshake, des compteurs effectifs ou la restitution native.

## Transmission à Maxwell : recette dédiée

Sur les seules machines et interfaces autorisées du banc, relever les versions et empreintes des binaires, l'état préalable de `RemoteAccess`, de l'interface et des routes. Le mode de configuration Host `WireGuardOnly` évite la création du fournisseur RRAS, mais requiert notamment le NAT emprunté attendu, le certificat serveur et l'admission du Host. Ne pas arrêter RRAS hors du périmètre autorisé.

1. Ouvrir une session autorisée par le parcours produit, relever l'identité de l'interface créée et le pair relu ; provoquer du trafic dans les deux sens et comparer les compteurs Tx/Rx et la date du handshake avant et après. Une simple négociation ne suffit pas à prouver le trafic.
2. Comparer les routes, adresses, préfixes autorisés et sélection de route attendus sur les deux extrémités. Exercer, uniquement si le banc le permet et selon son protocole de retour arrière, disparition ou modification d'une route détenue ; constater l'échec d'observation et la fermeture effective de la session.
3. Vérifier les refus d'admission, de second pair et de renouvellement hors contexte ; retirer une autorisation active et constater l'arrêt du trafic. Relever séparément les échecs et les délais effectifs.
4. Fermer la session et comparer interface, adresses et routes à l'état initial, sans supprimer les objets préexistants. Répéter une connexion ; consigner toute erreur de restitution et l'identité de la ressource concernée.

Toutes les sorties sont à expurger avant archivage : aucune clé privée, secret, configuration complète ou identité inutile. Les résultats du banc sont à ajouter séparément par son responsable ; ils ne sont pas présumés ici.
