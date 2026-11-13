# Cycle de vie RAS SSTP — tranche Sprint 12.6

**Cœur compilé et testé sur adaptateur injecté. Activation native désactivée.
Aucun SSTP réel, `Connected`, dial ou hangup sur l'hôte démontré/exécuté.**

## Frontière d'autorité

L'entrée publique `WindowsSstpLifecycle.ConnectAsync` retourne toujours
`ActivationDisabled`. `SstpInspectionRequest` est une demande consultative : ni
`LAB_ONLY`, ni GUID, pin PBK ou référence de texte n'accordent de permission.
Il n'existe aucune injection publique ni paramètre de commande de dial.

Le cœur interne exige `IDialAuthority.AcquireAsync` et une `DialAuthorityLease`
valide. Les seules implémentations livrées sont des fixtures du banc. Le contrat
de bail demande principal approuvé, PBK préexistant immuable pendant sa consommation
par RAS, entrée et endpoint exacts, identité et type EAP explicites, politique L3
signée valide/non révoquée, identifiant unique de cycle et propriété exclusive
qui couvre les autres processus. Une déclaration booléenne ne prouve pas ces faits.
Le cœur vérifie les identifiants non nuls, la requête et les préfixes privés ; il
fait confiance à l'implémentation d'autorité pour les garanties cryptographiques/OS.
Aucun vérificateur de signature SSTP ou producteur natif de bail n'est livré.

La protection native est indépendante : `DialAuthorityLease.NativeCapability`
retourne inconditionnellement `null`, sans override possible. Le constructeur de
`NativeDialCapability` est privé et n'a aucune fabrique. Même une autorité fixture
positive ne peut donc appeler RAS par `NativeRasDialAdapter.Start`. Cette porte
refuse avant allocation, PBK, EAP ou appel natif. Une évolution exige du code
d'autorité et une nouvelle qualification, pas une variable d'environnement.
Ce dispositif n'est pas une isolation contre du code arbitraire déjà exécuté
avec les privilèges du processus (réflexion, modification de l'assemblage).

## États et concurrence

| Phase | Contrat |
| --- | --- |
| `Authorizing` | Acquisition d'un bail et baseline avant toute tentative. Refus sans appel natif si incomplet. |
| `Dialing` | Un seul démarrage par objet. Callback conservé, y compris s'il précède le retour initial. |
| `Verifying` | Statut OS connecté sans `dwError`, projection PPP/EAP et observations de routes corrélées. |
| `QualifiedCandidate` | Candidat interne ponctuel uniquement, jamais `Connected` public. Positif sur fixtures seulement. |
| `Stopping` | Un hangup au maximum sur le handle retourné exclusivement possédé ; polling indépendant de l'annulation. |
| `Stopped` | `ERROR_INVALID_HANDLE` confirmé, ressources libérées et restauration des routes attestée par le fournisseur. |
| `Rejected` | Aucune session possédée créée, ou refus prouvé sans effet ; ne signifie pas déconnexion OS. |
| `Quarantine` | Effet/propriété/nettoyage inconnu ; conservation du cycle et du bail, aucune nouvelle tentative ou nettoyage global. |
| `Busy` | Une autre commande possède le sérialiseur. Aucun second dial. |

Les commandes sont sérialisées par `SemaphoreSlim`. `StopAsync` annule une
connexion en cours avant d'attendre le sérialiseur. L'annulation est vérifiée
avant l'autorité, après acquisition, avant démarrage, pendant le polling et après
vérification. Un `Start` Win32 déjà engagé est attendu jusqu'à son retour pour
collecter le handle ; le travail natif n'est jamais abandonné avec `WhenAny`.
Le handle retourné est conservé même si le code initial signale une erreur.
Une exception dans `Start` rend ses effets inconnus et met en quarantaine.

Le callback ne lance aucun appel RAS et n'attend aucune commande. Il garde une
erreur terminale persistante, sans file d'événements non bornée. États en pause
(donc éventuel besoin UI) et déconnexion sont fatals. Une notification `Connected`
ne remplace jamais le statut OS. Aucun thread/callback ne publie de secret.
Le cycle est conservé dans un registre interne avant le démarrage et jusqu'au
teardown confirmé ; perdre la référence de l'appelant ne libère pas le delegate.
Une quarantaine garde cette racine. Aucun finalizer ne raccroche une session.

Les délais sont monotones (`TimeProvider` injectable) et bornent les boucles :
polling 1 ms à 1 s, connexion au plus 2 min, teardown au plus 1 min.
**Ils ne bornent pas les appels synchrones RAS, l'acquisition d'autorité ou le
fournisseur de preuves.** Aucune garantie de retour dans un délai absolu en cas
de blocage Win32 n'est revendiquée. Un arrêt attend également un démarrage bloqué.

## Propriété et teardown

Microsoft documente que `RasDialW` peut référencer une connexion préexistante.
Un inventaire préalable ne ferme pas la course entre processus ; un mutex local
ne constitue pas l'exclusivité demandée. Le cœur refuse l'absence d'exclusivité
avant démarrage et met en quarantaine un résultat référencé/ambigu, sans adopter
ni raccrocher le handle. Aucun handle découvert par nom ou inventaire n'est accepté.

L'adaptateur natif ne déclare jamais `Exclusive` : même si sa porte évoluait,
le simple retour `RasDialW` reste `ReferencedOrAmbiguous` jusqu'à une preuve
d'exclusivité native distincte. Cette preuve manque.

Pour un résultat `Exclusive` fourni par le banc, une erreur initiale, un rejet
de preuve ou une annulation déclenche exactement un hangup. Le marqueur est fixé
avant l'appel : erreur ou exception ne permet pas de deuxième hangup. L'expiration
du droit d'accès ne dispense pas de nettoyer un handle encore exclusivement
possédé. La perte de propriété interdit le cleanup et conserve la quarantaine.

Un retour hangup réussi ou `RASCS_Disconnected` ne prouve pas le teardown.
Le cœur attend `RasGetConnectStatusW == ERROR_INVALID_HANDLE (6)` et recontrôle
la propriété ; une autre erreur ou une expiration garde les ressources et le bail.
Après invalidation confirmée, le callback est fermé et l'adaptateur libère ses
buffers ; les routes doivent ensuite être réconciliées avec la baseline.
Une restauration inconnue garde la quarantaine et le bail même si le handle
n'existe plus. Aucune route n'est supprimée par ce module.

La quarantaine est volontairement persistante **dans le processus**, sans retry
ou libération automatique. Il n'existe pas de superviseur durable de récupération,
de budget global de quarantaines ou de réconciliation après crash. L'arrêt du
processus n'est pas une preuve de teardown. Ces points interdisent l'activation.

## Vérification composée

Le statut OS doit être `RASCS_Connected`, avec succès de l'appel et `dwError=0`.
`RasGetProjectionInfoEx` doit retourner une structure de version/taille attendues,
type PPP, négociation IPv4 sans erreur, adresse client privée non nulle, EAP du
type approuvé et absence de bundle/multilink. Le type PPP ne prouve pas SSTP.

`ISessionEvidence` doit corréler le même handle, le nonce de session, l'identifiant
de politique signée, l'adresse PPP, le LUID et l'index approuvés. Il doit attester
le transport SSTP effectif, la réconciliation de baseline et les contraintes
IPv6/DNS. Les lignes sont bornées à 4 096 et passent dans l'évaluateur réel de
routes : préfixes privés exacts, absence de `/0` sur l'interface sélectionnée,
absence de route inattendue, doublon ou chevauchement étranger ambigu.
Statut et projection sont relus après les routes ; toute divergence, révocation,
annulation ou erreur callback empêche le candidat. Aucun fournisseur natif de
ces attestations n'existe : un résultat de l'observateur seul ne suffit pas.

Le candidat reste une observation ponctuelle. Le cœur le surveille désormais
après retour : bail, propriété, callback terminal, statut RAS, même projection
PPP/EAP, identité de session et preuves routes/IPv6/DNS sont recontrôlés sous
le même sérialiseur toutes les secondes au plus (intervalle interne 10 ms–1 s).
Une révocation ou une dérive déclenche l'arrêt du handle exclusivement possédé ;
une propriété perdue interdit le hangup et garde la quarantaine. Le jeton de
l'appelant demeure surveillé après retour du candidat. `Completion` restitue
le résultat terminal interne ; aucun état `Connected` public n'en découle.

Le moniteur utilise encore les fournisseurs d'autorité et de preuves injectés,
uniquement livrés sous forme de doubles. Il ne vérifie donc pas lui-même une
signature, un certificat, une révocation externe ou des routes OS. Un échec du
temporisateur déclenche aussi un arrêt. Les appels synchrones de fournisseurs
restent non bornés ; l'intervalle n'est pas un SLO de révocation. Les échantillons
ne constituent pas une preuve atomique contre tous les changements OS et aucun
moniteur durable après crash ni admission produit n'est livré. Voir le
[bilan de supervision](SUPERVISION_20261106.md).

## Adaptateur Rasapi32 et identité

Les structures/imports sont générés par CsWin32, sans layout manuscrit.
L'allowlist d'assemblage contient aussi `CloseHandle`, dépendance générée des
types de handles Windows ; le cycle ne l'appelle pas et ne l'utilise jamais
pour libérer un `HRASCONN` (teardown exclusivement par `RasHangUpW`).
Le code de dial dormant initialise `HRASCONN` à nul, fixe PBK et entrée explicites,
copie un nom EAP non vide et un blob borné, utilise un callback RAS conservé,
et garde paramètres/extensions/blob jusqu'au teardown. Les buffers natifs sont
effacés puis libérés après confirmation ; sur doute ils restent retenus.
La fonction de lecture de projection décode les octets IPv4 en ordre réseau,
le type EAP négocié et les indicateurs de multilink. Les tests natifs de cette
tranche traversent uniquement statut/projection avec handle nul.

Il n'existe aucune acquisition réelle d'identité EAP. La future implémentation
doit lier au principal approuvé un `RasGetEapUserIdentityW` non interactif,
refuser `ERROR_INTERACTIVE_MODE` et `ERROR_INVALID_FUNCTION_FOR_ENTRY`, vérifier
l'identité attendue, la configuration/certificat et leur validité/révocation,
puis qualifier l'absence de prompts ou d'identifiants ambiants jusqu'au dial.
Les champs de mot de passe vides ne constituent pas cette garantie. Aucune
lecture de credentials, création/modification PBK, procédure CA, UI ou shell.

## Blocages exacts et prochain critère

1. Producteur d'autorité indépendant et vérification de politique L3 signée,
   liant principal, PBK/EAP, endpoint, session, validité et révocation.
2. Provenance PBK/EAP stable jusqu'à sa consommation par RAS ; le pin/ACL
   consultatif actuel ne verrouille pas la résolution des parents ni EAP externe.
3. Identité EAP non interactive explicite, garantie sans fallback Windows,
   qualification de la PKI/nom/révocation et des erreurs d'authentification.
4. Exclusivité native interprocessus ou sémantique de référence sûre démontrée,
   ainsi que drainage des callbacks et récupération/quarantaine après crash.
5. Fournisseur natif session/PPP/interface/routes, baseline/restauration,
   transport SSTP, contraintes IPv6/DNS et surveillance après vérification.
6. Laboratoire autorisé avec PBK/EAP préexistants et rollback vérifié, puis preuve
   corrélée du dial, de l'annulation/teardown, des échecs et du trafic privé.

Le prochain critère est un contrat d'autorité/provenance/exclusivité démontrable
pour une identité préexistante dans un laboratoire autorisé. Répéter des fixtures
ne lève pas ce verrou. L'accès Hyper-V explicitement refusé n'est pas retenté,
par aucune route ; aucune utilisation/recréation de la procédure CA refusée.
HOME.BZH et phase 10E sont hors périmètre.

## Sources Microsoft consultées le 6 novembre 2026

- [RasDialW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasdialw) : callback asynchrone, handle même sur erreur, références existantes, EAP.
- [RasHangUpW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rashangupw) : confirmation par statut jusqu'à `ERROR_INVALID_HANDLE`.
- [RasGetConnectStatusW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetconnectstatusw) : erreur d'appel distincte de `dwError`.
- [RasGetProjectionInfoEx](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetprojectioninfoex) et [RAS_PROJECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-ras_projection_info) : disponibilité et union PPP/IKEv2.
- [RASPPP_PROJECTION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/ras/ns-ras-rasppp_projection_info) : négociation IPv4, EAP et multilink.
- [RASDIALPARAMS](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa377238(v=vs.85)) et [RASDIALEXTENSIONS](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa377029(v=vs.85)) : champs, EAP, callbacks et états en pause.
- [RasGetEapUserIdentityW](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgeteapuseridentityw) : mode non interactif, erreurs et allocation/libération.
