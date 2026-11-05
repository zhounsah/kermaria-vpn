# Sprint 12.4 — préadmission IKEv2 en lecture seule

**État : prototype isolé LAB_ONLY, NO-GO pour l'admission effective et pour
l'interopérabilité native.** Base : `f25ce75`. Ce module ne fait partie
d'aucun exécutable du workspace principal et n'ouvre aucun port.

## Décision et limites

Le module autonome `crates/kvp-ikev2-readonly` évalue une observation fournie
par l'appelant et une association explicite indépendante contre une
`VerifiedPolicy` de `kvp-policy`. Il exige une session déclarée active, une
observation fraîche (âge maximal configuré de 1 à 300 secondes), une politique
valide à l'instant de l'évaluation et une correspondance exacte organisation,
session, empreinte, hub, port et préfixe de route signé. L'absence d'une
condition conduit au refus. Les contrôles préexistants de la politique signée
vérifient aussi les associations, les routes et les ACL nécessaires.

Le résultat `Candidate` est une **préadmission consultative**, associée à une
révision ; ce n'est ni un jeton d'autorisation, ni une route installée, ni un
état « connecté ». Aucun paquet n'est admis au routeur. L'objet
`VerifiedPolicy` assure la vérification à sa création, mais l'appelant doit
garantir qu'il s'agit toujours de la politique courante et réévaluer après tout
changement, expiration, révocation ou disparition de session. Un résultat
mémorisé ne doit pas survivre à ces changements.

L'observation et l'association sont des entrées déclaratives : le module
n'authentifie pas leur origine, ne valide pas les certificats ni leur chaîne et
ne consulte pas RRAS ou la révocation externe. Une association dérivée de la
seule observation est interdite. Une future intégration doit établir une source
RRAS authentifiée et fiable, la liaison de l'identité au certificat, la
révocation, une horloge fiable, les autorisations et l'audit, puis imposer la
politique courante à chaque admission et à l'expiration. Aucun composant de
collecte ou d'application n'est livré ici. Les champs de diagnostic ne
contiennent ni secrets ni paquets ; aucun journal persistant n'est implémenté.

Le modèle de politique existant associe ses droits client à des objets L2
(hub, port et MAC). Leur utilisation pour identifier un accès IKEv2 L3 ne prouve
pas l'existence d'un adaptateur L3, d'un bridge ou d'un acheminement. Il faut
définir et valider cette frontière avant une intégration effective.

## Vérifications locales

- `cargo fmt --manifest-path crates/kvp-ikev2-readonly/Cargo.toml -- --check`
  sous Windows : code **0**.
- `cargo test --manifest-path crates/kvp-ikev2-readonly/Cargo.toml --locked
  --offline` sous WSL Ubuntu 26.04 : code **0**, deux tests d'intégration,
  aucune VM et aucune connexion. La fixture est signée par une clé de test ;
  le chemin réel de vérification de `kvp-policy` est utilisé. Les cas couverts
  incluent route absente ou non canonique, mauvais tenant, session, certificat,
  hub et port, liaison invalide, session inactive ou inconnue, horloge future,
  observation périmée et expiration de politique.
- Premier essai de test Windows : code **101**, compilation interrompue car
  `dlltool.exe` est introuvable. L'essai WSL initial sans cache : code **101**,
  dépendance indisponible hors ligne ; le test réussi utilise le cache Cargo
  local existant. Aucun résultat WSL ne valide Windows.
- La première fixture a été refusée par le validateur de politique : tests
  code **101** ; un binding manquant a été ajouté, puis les tests ont été
  relancés avec succès.

## Conditions avant preuve native

Le sprint 12.1 doit être effectivement livré et vérifié. Identifier
explicitement une VM DEV Windows Server 2025 isolée, avec outils et PKI de
laboratoire disponibles ; vérifier les autorisations, un point de retour et la
non-interférence avant toute action. Ensuite seulement, concevoir une campagne
RRAS/client Windows avec capture des identités, négociation, certificats et
révocation, droits L3, routes aller et retour, ACL, déconnexion et nettoyage,
ainsi que les refus et pertes de connectivité. Les licences et la compatibilité
RRAS restent à établir. Les conditions ne sont pas vérifiées dans ce chantier :
aucune VM n'a été modifiée et aucune preuve native n'est revendiquée.
