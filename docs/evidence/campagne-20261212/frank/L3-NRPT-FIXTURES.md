# Compatibilité des fixtures d’admission et de restitution DNS

12 décembre 2026. La première exécution de `Kermaria.Client.Tests --sprint11-2-network` a échoué à la compilation. L’ajout du grant Password avait fait dépendre le fichier d’admission commun de `Kermaria.NetworkAccess`. Plusieurs anciens harnais compilent ce fichier directement sans référencer les droits réseau.

La propriété et son attachement ont été transférés dans la partie KVP4 du type d’admission. Le client commercial garde la même propriété interne et le même chemin de vérification. Les harnais qui lient seulement la source d’admission retrouvent leur compilation. Les profils et le protocole QUIC restent inchangés.

Le rejeu `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --sprint11-2-network` donne un succès. Les tests exercent CIM NRPT, routes, propriété des règles, journal et restitution sur doubles. `dotnet run --project windows/client/Kermaria.Agent.Tests/L3QualificationTests.csproj -c Release` réussit avec le grant, le DNS signé, l’expiration au repos et les refus KVP4. Aucun changement de route, de règle NRPT ou de service Windows n’a été réalisé dans ce test. Les harnais WSS/CONNECT de l’orchestrateur restent hors du diff.

## Prévol DNS avant journal et diagnostic des étapes

Sur 1.0.74, le moteur a journalisé le grant admis et l’ouverture de session, puis le client est `Faulted` avec `InvalidOperationException`. Le code numérique ne permet pas d’attribuer l’échec à NRPT. Dans la fixture locale, une impossibilité d’inspection initiale du fournisseur NRPT entraînait pourtant la création d’un journal puis un échec du rollback, sans mutation Windows.

Le parcours Password effectue désormais cette inspection avant d’écrire le journal. Le contrôle par opération et la restitution existante restent nécessaires si une mutation a pu commencer. Un échec de restitution conserve le journal et l’erreur de départ. Le mécanisme historique conserve son comportement.

Le contrôle client enregistre des étapes fixes dans l’événement `password_l3_setup` du journal Application : transport/grant, prévol journal, adaptateur Wintun, paire, routes signées, DNS signé et revalidation finale. Aucun contenu du profil, DNS, adresse, secret ou exception n’est écrit par ces marqueurs.

`--sprint11-2-network` a reproduit la création indue du journal avant correction et réussit après. `L3QualificationTests` réussit également. Ce diff n’est pas dans le client 1.0.25 signé déjà installé. Le défaut client natif reste à identifier.

## Refus avant application sans restitution conditionnelle

L’examen du fournisseur natif a identifié une limite distincte. La commande CIM `Remove` identifie une règle par son nom. Elle ne reçoit pas de précondition d’instantané. Le fournisseur refuse donc de supprimer une règle, même quand son dernier état observé correspond, car il peut changer avant la suppression. Le client 1.0.25 contient ce refus.

La lecture locale du schéma par `Get-CimClass -Namespace root/Microsoft/Windows/DNS -ClassName PS_DnsClientNrptRule` confirme les entrées de `Remove` : `Force`, `GpoName`, `Name`, `PassThru` et `Server`. `cmdletOutput` est une sortie. Le contrôle n’a lu que les métadonnées des classes. Le constructeur WMI accepte l’espace de noms utilisé dans la source.

La fixture `--sprint11-2-network` a reproduit une création acceptée par le fournisseur sur double alors que la suppression correspondante était interdite. Après correction, le fournisseur refuse cette création avant tout appel à `Add`. La lecture reste disponible. Quand un grant vérifié contient du DNS, le client refuse la session avant journal, Wintun et routes et renvoie `signed_dns_restitution_unavailable`. Les grants comportant seulement des routes n’entrent pas dans ce prévol DNS. `L3QualificationTests` vérifie le motif de refus. Les contrôles de signature et d’expiration du DNS restent couverts sur fixtures.

Ces tests n’appliquent aucune règle Windows et la qualification DNS native reste bloquée. La cause du premier échec client reste à identifier. Le refus préalable attend l’intégration sur un candidat signé.

## Journal protégé observé sur le client 1.0.25

12 décembre, 17 h 30 Paris. Le reçu privé `fresh-1074-wintun-journal-readonly.json` confirme un journal écrit à 17 h 15 min 03 s lors de r2. L’inventaire par les commandes Windows relève zéro règle NRPT locale ou effective correspondante et zéro route de fixture résiduelle. La sonde séparée `fresh-1074-nrpt-management-contract.json` reproduit le même `ManagementClass.InvokeMethod` que le client. Elle renvoie un résultat absent pour les deux lectures. Le code installé refuse ce résultat incomplet lors de l’inspection puis pendant la restitution. Cette chaîne reproduit l’erreur masquée et le maintien du journal observés sur r2. Elle laisse le blocage de suppression conditionnelle entier.

Le journal antérieur bloque également les grants Password avec routes seules avant l’ouverture de Wintun. Le client distingue désormais ce cas par `signed_dns_restitution_pending`, sans effacement, en complément de `signed_dns_restitution_unavailable` pour le fournisseur qui ne sait pas restituer. `L3QualificationTests` vérifie les deux motifs et l’absence d’observation connectée. Le journal natif a été laissé en place.

## Reprise après preuve d’absence

Le parcours client dispose maintenant d’une reprise du journal DNS sous son verrou exclusif. Il valide les opérations et vérifie que chaque suffixe est absent à la fois de l’inventaire NRPT local et de la politique effective. Le cas mixte, une règle locale ou effective présente et un journal changé conservent le refus. Aucune règle Windows ne peut être retirée par ce parcours.

Si une lecture CIM est nulle sans code d’échec, la reprise peut demander une corroboration stricte par les commandes Windows `Get-DnsClientNrptRule` et `Get-DnsClientNrptPolicy -Effective`. Le processus local borné à huit secondes utilise le Windows PowerShell du système, sans profil, avec les modules de Windows et contrôle de signature système. Le résultat doit confirmer explicitement que les deux inventaires sont entièrement vides. Une erreur, une sortie incomplète ou un inventaire non vide dans ce parcours de corroboration préserve le journal. Ce contrôle ne redéfinit pas un résultat CIM nul comme absence générale.

`Kermaria.Client.Tests --sprint11-2-network` et `L3QualificationTests` passent. Les fixtures couvrent les preuves positives, le résultat nul non corroboré, l’erreur CIM, une règle présente, la sortie de corroboration invalide et le journal modifié pendant la vérification. Le chargement du module signé a été vérifié en Windows PowerShell sans exécuter les commandes d’inventaire. Aucun changement de règle, d’adresse ou de route n’a été réalisé dans ce test. Un client installé reste nécessaire pour qualifier la reprise avec le grant routes seules et confirmer OFF.

## Reprise et refus DNS observés avec 1.0.26

Le MSI signé 1.0.26 préserve le journal lors de la mise à niveau. En r3 routes seules, le parcours normal libère le journal, ouvre Wintun et transporte des octets dans les deux sens. La relecture pendant la session ne trouve plus le journal. [Reçus r3 et restitution](L3-EMISSION-GRANT-DIAGNOSTIC.md)

En r4 avec DNS signé, le reçu `fresh-1074-dns-refusal-1026.json` atteste le refus avant création de l’adaptateur, avec le code exact `signed_dns_restitution_unavailable`, zéro route de fixture, zéro règle NRPT locale ou effective et aucun journal. Le reçu `fresh-1074-cli-off-1026-R4Refusal.json` atteste ensuite `Idle`, zéro socket extérieure et aucun résidu de fixture. Ce résultat valide la garde de sécurité native. L’application positive du DNS par suffixe reste bloquée par la restitution conditionnelle.

Les autres contrats Windows et les essais isolés de concurrence sont consignés dans [Restitution conditionnelle du DNS signé sous Windows](DNS-NRPT-RESTITUTION-CONDITIONNELLE.md).
