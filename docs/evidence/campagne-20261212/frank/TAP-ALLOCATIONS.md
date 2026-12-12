# 12 décembre 2026 · Allocations du lecteur TAP

Le lecteur conserve un tampon de 1 519 octets sous son sémaphore exclusif. L’octet excédentaire sert à détecter une trame hors borne. Chaque appel rend un tableau indépendant de la longueur reçue. Le tampon intermédiaire est effacé avant libération du sémaphore, en totalité si une erreur empêche de connaître la taille valide. L’autorisation avant et après lecture et la validation Ethernet restent obligatoires.

Le témoin en mémoire échouait avant le correctif sur la rétention des octets dans le tampon de lecture. `dotnet run --project windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj -c Release -- --tap-frames` passe 30 contrôles dont réutilisation, propriété des tableaux, dépassement, trame courte, erreur, annulation et retrait en cours de lecture. La suite `PasswordReconnectTraceTests.csproj` passe également.

La sonde de Robert `lab/protocol-performance/Measure-TapFrameCost.ps1` du commit 3aaf9a3d compile le type du client en mémoire. Sur RDC-07, PowerShell 7.6.9 et runtime .NET 10.0.14, chaque case compare 10 000 lectures synchrones de MemoryStream et vérifie les 20 000 appels d’autorisation ainsi que les octets reçus. Deux premiers processus séparés ont mesuré 903 puis 1 183 ns par grande trame avec des coûts d’initialisation variables. Le rejeu croisé charge les deux sources dans la même compilation, en renommant la classe de référence. Après un échauffement pour les deux tailles, 16 passages par version alternent l’ordre des appels à Sample à chaque passage. [64 mesures](tap-allocations.csv)

| Taille | Allocation médiane avant et après | Durée médiane avant et après |
| --- | ---: | ---: |
| 60 octets | 1 632 → 88 octets | 668,03 → 619,80 ns |
| 1 514 octets | 3 088 → 1 544 octets | 886,51 → 850,25 ns |

Le bénéfice mesuré est de 1 544 octets alloués en moins par trame. Les temps CPU varient entre passages sur ce poste partagé. Le gain de débit ou de latence sur pilote et tunnel installé reste à mesurer.
