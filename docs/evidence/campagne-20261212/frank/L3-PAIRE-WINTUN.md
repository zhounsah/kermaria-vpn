# L3 Password sur paire IPv4 · 12 décembre 2026

Base `65610a53`, worktree `codex/vpn1212-frank`. Recette locale de source sur Windows avec .NET 10.0.405. L'installeur et la recette Windows active relèvent de Maxwell.

Le profil commercial exporte l’adresse du voisin comme IP client et l’interface routeur comme pair. Le client sans grant limite les paquets aux deux adresses du /30. Le routeur IPv4 refuse la livraison à sa propre IP et permet le transit entre interfaces explicitement autorisées. Le trafic applicatif de bout en bout vers un réseau administré requiert l’option B validée le 3 décembre. [Décision](../../../context/DECISIONS.md) · [Contrat de routage](../../../ADR-008-ROUTAGE-IPV4-LAB.md)

Le client vérifie désormais que l’index IPv4 représente le GUID fourni par le LUID Wintun avant de préparer l’interface. Il attend l’adresse Preferred et une route /30 directe effectivement sélectionnée vers le pair. Un index réattribué, une route par une autre interface et une route indirecte font échouer la préparation avant publication de l’état prêt. Le retrait relit le GUID et le préfixe, n’efface que l’adresse /30 attribuée et vérifie sa disparition. Une divergence de préfixe produit une erreur de restitution.

Les nouveaux contrôles sont indépendants du type d’authentification sur le parcours IPv4 Wintun, y compris le chemin V1 certificat. Les tests de source ci-dessous n’ouvrent aucun adaptateur, ne modifient aucune route et n’exercent pas les API Windows de mutation.

| Commande | Observation |
| --- | --- |
| `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationTests.csproj -c Release` | Sortie 0. Le contrôle de sélection accepte le GUID attendu et la route directe exacte. Il refuse un GUID différent ou inexploitable, un autre index, une route indirecte, un hôte /32 ou un /30 étranger. Les refus du codec hors paire, l’annulation avant injection et les liaisons KVP4 du profil passent. |
| `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationRouting.csproj -c Release` | Sortie 0. Réponse ARP liée à la passerelle, refus des trames incohérentes et refus des préfixes/DNS hors grant dans la version de départ. |

Maxwell relève l’identité réelle de la carte, le /30 sélectionné, le PID et la révision moteur, les refus Password/TLS et la restitution après OFF et perte transport. Ce lot n’établit aucun résultat natif ni résultat de débit.
