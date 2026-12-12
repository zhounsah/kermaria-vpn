# Corrélation de l’événement WireGuard Host — 12 décembre 2026

Le lead indique un événement EventSource `Kermaria-NativeGateway-Host`, niveau `Verbose`, identifiant `3`, nommé `WireGuardPeerObserved`, avec les champs `leaseId`, `interfaceId`, `observedUnixMs`, `handshakeUnixMs`, `txBytes` et `rxBytes` non signés pour les compteurs. Selon cette transmission, l’événement provient de l’échantillon exact retourné par `ObserveBindingAsync` pour le holder. **Ce code Host n’est pas présent dans la base `43e3e498` de ce worktree et son schéma n’a pas été vérifié ici.** Vérifier les types et la version de l’artefact intégré avant collecte.

La recette de `43e3e498` interroge séparément la carte et le journal ; elle ne consomme pas elle-même cet événement. L’incrément qui accompagne ce document normalise le GUID de carte de ses reçus en format `D`, majuscules, avant hachage. Les reçus créés par la version antérieure peuvent avoir utilisé une autre représentation ; ne pas mélanger ces versions pour une corrélation.

## Corrélation à appliquer par le collecteur

Sur la même passerelle, le même processus Host et la même exécution de recette, conserver uniquement les événements de la source, du niveau et de l’identifiant ci-dessus. Rejeter une charge utile manquante, un GUID nul, un entier négatif ou un champ non décodable. Le type exact de `interfaceId` doit être confirmé dans le Host intégré ; les règles ci-dessous supposent qu’il représente le GUID de l’interface et ne s’appliquent pas s’il s’agit d’un index ou d’un LUID.

Le PID est à relever dans l’en-tête ETW, pas dans les champs annoncés de l’événement. Pendant que le processus existe encore, vérifier qu’il appartient au service SCM SYSTEM `KermariaVpnNativeGateway`. Sur cette même machine, recomposer `hostIdentitySha256` avec le SHA-256 UTF-8 de `UUID-machine-D-en-minuscules|PID-décimal|StartTime-UTC-Ticks`, comme dans `Read-HostIdentity` du script. Le comparer au reçu `Active` ; si le processus a disparu avant cette vérification ou si l’en-tête ne fournit pas son PID, la continuité du processus n’est pas établie.

Comparer aux champs du reçu `Active` de cette version :

1. `leaseIdSha256` = SHA-256 des octets UTF-8 de `([guid]leaseId).ToString('D')`, en minuscules pour le texte GUID ; le digest est affiché en hexadécimal majuscule.
2. `interfaceIdSha256` = SHA-256 des octets UTF-8 de `([guid]interfaceId).ToString('D').ToUpperInvariant()` ; le digest est affiché en hexadécimal majuscule.
3. `observedUnixMs` et `handshakeUnixMs` sont des millisecondes depuis l’époque Unix. Vérifier la plausibilité de l’heure et situer les observations par rapport aux horodatages UTC `first.timestampUtc` et `second.timestampUtc` du reçu. Prévoir des événements émis entre ces deux lectures et vérifier l’ordre effectif ; des lectures voisines peuvent partager la même milliseconde.
4. Traiter `txBytes` et `rxBytes` comme `UInt64`. Pour le même bail et la même interface, vérifier que les deux compteurs observés ne diminuent pas et que le trafic utile prévu produit les variations attendues. Un retour à zéro ou une diminution rend la comparaison inconcluante jusqu’à identification d’un remplacement ou d’un redémarrage.

Exemple de calcul en mémoire, avec `$event` déjà décodé par un collecteur autorisé ; ne pas journaliser l’objet brut :

```powershell
function DigestUtf8([string]$value) {
    $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($value))
    [Convert]::ToHexString($hash)
}
$lease = [guid]$event.leaseId
$iface = [guid]$event.interfaceId
if ($lease -eq [guid]::Empty -or $iface -eq [guid]::Empty) { throw 'identité absente' }
$leaseDigest = DigestUtf8 $lease.ToString('D')
$interfaceDigest = DigestUtf8 $iface.ToString('D').ToUpperInvariant()
# Comparer uniquement $leaseDigest et $interfaceDigest aux champs du reçu Active.
```

L’événement ne porte pas la clé publique : la recette lie son digest au bail par la preuve du journal Host et par sa propre lecture du pilote. Les lectures du script et les événements Host sont distincts et non atomiques ; il ne faut pas exiger l’égalité octet par octet de compteurs provenant d’instants différents, ni présenter leur seule proximité temporelle comme une lecture identique. Un événement absent, une perte ETW, une différence d’identité ou un horodatage impossible ne constitue pas un PASS.

La corrélation atteste uniquement l’observation associée au holder, sous réserve de la vérification du code intégré. L’admission et la révocation WFP restent à établir par les contrôles existants, et la remise de trafic applicatif par des échanges observés. Les traces brutes peuvent contenir identifiants et autres événements Host : les garder dans le circuit privé de Maxwell et archiver seulement les résultats expurgés. Aucune collecte ETW ni intervention sur le Host n’a été exécutée dans ce worktree.
