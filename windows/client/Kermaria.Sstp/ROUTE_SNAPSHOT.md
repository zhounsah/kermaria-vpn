# Observateur de routes IPv4 Windows — Sprint 12.6

**Prototype consultatif en lecture seule. `LaunchEnabled=false` et connexion
SSTP `Unknown` pour tous les résultats.** Aucun raccordement à WPF, à l'API, au
service ou à l'admission. Aucun appel de dial, de modification ou de suppression
de route. Cette tranche part de `fb9cbbc166ebc33baf28d95baf394f2cc1d46085`, branche
`codex/s12-sstp-route-observer`, worktree `s12-sstp-route-observer`.
Les écritures de source et de documentation restent dans ce module et son banc.
Les consignes et documents partagés ont été lus ; ils ne sont pas modifiés.

**Actualisation cycle de vie :** la tranche `s12-sstp-dial-lifecycle`, base
`4bf9a8b`, réutilise `Evaluate` dans une vérification composée sur fixtures :
handle/session/politique, projection PPP/EAP, LUID/index et routes exactes.
Le fournisseur natif de ces liens d'autorité reste absent ; l'observateur
ne les invente pas. Les imports `RasDialW`/`RasHangUpW` existent désormais dans
l'assemblage, derrière une porte native sans producteur de capacité ; le lecteur
de routes reste consultatif. Voir [LIFECYCLE.md](LIFECYCLE.md) et
[VALIDATION_DIAL.md](VALIDATION_DIAL.md). Activation publique toujours désactivée.

## Entrée et frontière de confiance

`WindowsRouteSnapshotObserver.Observe(RouteSnapshotRequest, CancellationToken)`
compare une observation OS locale à une sélection explicitement fournie :

| Donnée | Vérification |
| --- | --- |
| `InterfaceLuid` | Non nul ; résolution native vers l'index avant et après la lecture. |
| `InterfaceIndex` | Non nul ; correspondance exacte avec la résolution et chaque route de l'interface sélectionnée. Aucune recherche par nom ou adoption d'interface. |
| `PrivateIpv4Prefix[]` | 1 à 64 préfixes immuables, copiés à la construction de la requête ; doublons, chevauchements et éléments nuls refusés. |

`PrivateIpv4Prefix.TryParse` vérifie seulement la syntaxe et l'inclusion dans
RFC1918 : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. Quatre octets décimaux
et une longueur décimale explicite ; pas de zéro initial, signe, espace, format
abrégé, hexadécimal, IPv6, caractère de contrôle ou bit hôte non nul. Le préfixe
entier doit rester privé. `/32` privé est admis ; `/0`, public, loopback,
link-local et CGNAT sont refusés. Aucun préfixe actif par défaut.

**Ces types ne portent aucune autorisation.** Une chaîne valide, un LUID, un index,
un nom `LAB_ONLY`, une référence d'approbation ou une correspondance de routes
ne valent jamais politique signée ni preuve de provenance. L'observateur n'accepte
aucun texte de politique, statut SSTP, chemin de script ou commande à exécuter.
La future autorité devra fournir indépendamment les destinations autorisées et
l'interface réellement liée au cycle RAS approuvé. Cette autorité reste absente.
Tout appelant peut fabriquer une sélection ; son résultat demeure consultatif.

## Lecture native bornée et libération

Les imports et structures sont générés par Microsoft.Windows.CsWin32 **0.3.367**,
déjà épinglé dans le module. Cible Windows **x64** / .NET 10. Les nouveaux imports
limités à System32 sont `GetIpForwardTable2`, `FreeMibTable` et
`ConvertInterfaceLuidToIndex`. Aucun layout Win32 manuscrit, offset constant ou
`Marshal.PtrToStructure` sur un tableau de taille non bornée.

Un seul appel `GetIpForwardTable2(AF_INET)` lit la table du compartiment courant.
`NumEntries` est contrôlé avant de créer le span ou de lire une ligne : maximum
**4 096** entrées, sans troncature ni retry. Le span utilise le champ et la taille
de ligne générés, y compris l'alignement. La copie managée contient uniquement
LUID/index, destination/longueur, prochain saut, métrique, durée de validité et
indication loopback. La lecture d'adresse utilise les quatre octets en ordre
réseau, sans dépendre de l'interprétation entière en ordre hôte.

Cette borne limite le parcours et la copie managés. Windows alloue lui-même le
tampon avant de retourner son nombre d'entrées : **aucune borne de l'allocation
interne Windows ni de la durée de son appel synchrone n'est garantie**. L'API ne
fournit pas de longueur d'allocation indépendante ; le lecteur repose sur le
contrat de tampon valide retourné par Windows, sans prétendre isoler une DLL ou
un noyau compromis.

Le pointeur est initialisé à nul et libéré exactement une fois dans `finally`
par `FreeMibTable` s'il est non nul, y compris sur erreur, taille excessive,
ligne invalide, annulation ou exception après allocation. Aucun pointeur natif
n'est exposé au public. Pas de cache ni de handle de session.

## Refus et résultats

Une table nulle sur succès, une famille différente d'IPv4, un port non nul,
LUID/index nul, une longueur hors 0–32 ou des bits hôte non nuls rendent la table
inexploitable. Une erreur native ou d'interop, une allocation managée impossible,
une table excessive, une annulation ou une identité incohérente produisent
`State=Unknown`, avec une raison typée et éventuellement le code Win32 numérique.
Aucun texte d'exception, adresse ou identifiant d'interface n'est journalisé.
Les représentations textuelles des entrées et lignes sont masquées.

Sur l'interface sélectionnée, chaque ligne doit être privée, canonique, de durée
de validité non nulle, sans indication loopback, et correspondre exactement à un
préfixe attendu. Une route par défaut, publique ou inattendue est refusée. Deux
lignes pour le même préfixe sont ambiguës, même avec une métrique différente ou
un autre prochain saut. La correspondance d'un seul des deux identifiants
d'interface est toujours refusée.

Sur une autre interface, une route non `/0` qui chevauche une destination
attendue est ambiguë : doublon, route couvrante ou route plus spécifique.
L'observateur ne calcule pas le meilleur chemin ni la métrique totale Windows.
Les routes par défaut et publiques étrangères sans chevauchement restent dans
la copie interne pour l'analyse, sans être acceptées comme routes attendues.
Une route `/0` sur une autre interface n'invalide pas seule la sélection.

La règle est volontairement restrictive : une route hôte automatiquement ajoutée
sur l'interface visée est inattendue si elle n'est pas explicitement demandée ;
des préfixes attendus qui se chevauchent sont refusés. Les broadcasts, interfaces
LAN et tunnels usuels peuvent donc être refusés. Aucun assouplissement implicite.
Le prochain saut et la métrique sont des observations, sans validation de gateway,
propriété ou authenticité. Ils ne permettent jamais de départager un doublon.

| État | Signification limitée |
| --- | --- |
| `Unknown` | Observation refusée, impossible ou incohérente ; aucune affirmation de présence/absence complète. |
| `ExpectedRoutesObserved` | Toutes les destinations demandées ont exactement une correspondance, dans cet instantané et sous ces contrôles. |
| `ExpectedRoutesMissing` | Instantané exploitable sans contradiction détectée, mais au moins une destination demandée est absente. Aucune affirmation de déconnexion SSTP. |

Le résultat expose seulement états, raison, code natif et nombre total d'entrées
pour une comparaison exploitable. Tous les résultats gardent `Connection=Unknown`
et `LaunchEnabled=false`. La comparaison ne donne ni permission de dial, ni
preuve de transport SSTP, de propriété de route, de livraison de trafic ou de
bonne configuration DNS/IPv6. Aucun import ne peut créer/supprimer une route.

L'annulation est vérifiée avant les appels, après leur retour, pendant la copie
et avant de publier le résultat. Elle ne peut interrompre Win32 engagé.
La résolution LUID/index avant/après détecte certaines courses ; elle ne verrouille
ni interface ni table, ne prouve pas une baseline inchangée et ne garantit pas
une cohérence atomique avec une session. Aucun parcours d'autres compartiments,
observation IPv6, journal de changements ou calcul de trafic effectif.

## Tests et qualification restante

Le [rapport de validation](VALIDATION_ROUTES.md) sépare les buffers fabriqués des
appels Windows réels. `--route-native` ne crée aucun fichier de profil ou route,
n'appelle aucun dial, ne modifie aucune configuration ni ACL. Seuls les builds
écrivent leurs artefacts sous les deux projets. Les cas emploient une sélection
privée `LAB_ONLY` interne au banc ; elle n'est jamais une politique de production.

Avant qualification SSTP : autorité et identité de session approuvées, corrélation
RAS/projection/interface, état transport, baseline avant/après et démontage,
routes réelles attendues et trafic privé restent à démontrer dans un laboratoire
autorisé. Aucun positif SSTP natif n'est revendiqué. Windows Server 2025,
x86/ARM64, évolutions concurrentes et autres compartiments restent non qualifiés.
L'accès Hyper-V RDC-07 refusé n'a pas été retenté par une autre voie. Aucun accès
VM ou changement HOME.BZH ; phase 10E suspendue. Le cœur de dialer est maintenant
codé/testé sur injection interne ; son démarrage natif et sa qualification restent bloqués.

## Références Microsoft officielles consultées

- [GetIpForwardTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2) : lecture locale, familles, allocation et erreurs.
- [FreeMibTable](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-freemibtable) : libération du tampon alloué par les API de tables.
- [MIB_IPFORWARD_TABLE2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_table2) : nombre de lignes et alignement du tableau.
- [MIB_IPFORWARD_ROW2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2) : LUID/index, destinations, route par défaut, prochain saut, validité et métriques.
- [ConvertInterfaceLuidToIndex](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfaceluidtoindex) : correspondance native et erreurs.
- [SOCKADDR_INET](https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-sockaddr_inet) et [SOCKADDR_IN](https://learn.microsoft.com/en-us/windows/win32/api/ws2def/ns-ws2def-sockaddr_in) : famille, union et ordre des octets.
- [Microsoft CsWin32](https://github.com/microsoft/CsWin32) : génération ciblée des imports et structures Win32.
