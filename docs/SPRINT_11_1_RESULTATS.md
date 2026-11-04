# Sprint 11.1 — administration et enrôlement, résultats du 4 novembre 2026

Base `651416f`, branche `lab/p10-realdata-trial-01`. La phase 10E est suspendue. Toutes les opérations de ce sprint sont limitées à du code local et au laboratoire privé ; aucune mutation HOME.BZH de production.

Commits de fonctionnalité intégrés : Rust `541d9d1`, `ae3fb5b`, `aa2960e` ; API/Web `f29d498`, `99d3661`, `9aa7281`, `8ac81d6`, `8a4dcab` ; Windows `b13fdb8`, `65362af`. Le verrouillage des dépendances est `ced9274` ; les bancs et prévols sont `4f9d7f0`, `912a6b1`, `6b10828`, `d532f6a`, `01b3b45`. Les contrats et limites sont dans `bb38645`, `ad81fe1`, `032fe66`, `07f4627`.

## Livré dans le code

- Le [contrat](CONTRAT_SPRINT_11_1.md) distingue `requested`, `signed`, `applied` et `connected`. Une réponse Web seule ne constitue pas un état effectif.
- Le moteur Rust reçoit des intentions d'enrôlement par un canal interne authentifié, vérifie organisation, hub, VLAN, MAC, certificat et ACL, journalise la demande et refuse la promotion sans politique valide. Un outil d'autorité distinct approuve et signe une révision Ed25519 ; le processus Web ne détient pas cette clé. La confirmation `applied` exige la présence du binding dans la politique effective. Les sessions restent lues dans l'état du moteur.
- Control API et Web fournissent un formulaire d'enrôlement, RBAC administrateur/auditeur, validation stricte, idempotence et audit durable. La validation de CA est auditée. Un manifeste public de profil machine ne peut être exporté qu'après confirmation d'application. Une liste générale des enrôlements n'est pas encore fournie : son endpoint refuse avec 503 plutôt que d'inventer un état.
- Le service Windows sait importer localement un manifeste public version 2 avec privilèges élevés, ACL protégées, révision monotone, vérification de CA/certificat/MAC PnP et rechargement des profils sous SCM après la fin d'une session. WPF réutilise `list` et `connect`. Le certificat machine et sa clé privée doivent déjà être installés dans `LocalMachine\\My` ; la CA doit être présente dans `LocalMachine\\Root`. L'import manuel élevé reste une étape du parcours.

## Vérifications exécutées

- Le [parcours réel sur loopback Windows](../lab/evidence/sprint11-1/real-control-loopback.json), daté du 4 novembre à 19:24 UTC, a relié la vraie API .NET au vrai serveur Rust : demande administrateur, refus auditeur 403 et inter-organisation 403, rejeu 200, charge modifiée 409, signature Ed25519 par outil séparé, redémarrage du moteur sur la révision 2, puis confirmation `applied`. Le moteur voit les ports 1 et 2. Le banc utilise une PKI éphémère LAB_ONLY et nettoie ses clés temporaires. Il ne fait intervenir ni WPF ni NDIS.
- [Rust natif Windows](../lab/evidence/sprint11-1/rust-native-tests.txt) : build serveur Release et tests `kvp-policy`/`kvp-server` réussis. [Tests API](../lab/evidence/sprint11-1/api-local-tests.txt), build Release .NET API et client Windows sans avertissement/erreur, tests Windows sur doubles, tests Web 11/11 et build Web réussis. Ces tests ne prouvent pas l'import sous SCM dans les VM.
- [Prévol privé](../lab/evidence/sprint11-1/private-preflight.json) et [sonde d'underlay](../lab/evidence/sprint11-1/private-underlay.json) : QUAL `198.18.10.3`, C2 `198.18.20.3`, relais sur `.1` de chaque réseau, sans route par défaut ni forwarding invités. Les services SCM étaient `Running` sous LocalSystem, les miniports `Disconnected`. La sonde ICMP du moment a obtenu 0/3 vers chaque adresse relais. Ce résultat ne démontre pas la cause de l'absence de réponse ni le fonctionnement ou l'échec de QUIC.

## Statut et suites

**Sprint 11.1 : partiel, NO-GO sur le critère final.** Aucun parcours Web → import machine → clic WPF → session moteur → ping miniport QUAL/C2 n'a été observé avec ces nouveaux commits. Le hub administratif vide ne peut pas encore être promu en premier hub/port signé ; l'enrôlement actuel exige un hub et un port existants dans une politique signée. L'interface utilise encore des identités administratives locales LAB_ONLY, sans gestion de sessions produit complète. La délivrance du certificat machine et de sa clé, le provisionnement sans import manuel, l'import natif dans les VM et l'affichage d'un client `connected` après ce nouveau flux restent à faire ou à qualifier.

La politique et les certificats du prévol privé sont éphémères et doivent être recontrôlés avant tout nouvel essai. Ne pas extrapoler les preuves Ethernet et WPF des campagnes antérieures à ce parcours. La phase 10E reste suspendue ; ses risques de durée de vie NDIS et de signature production restent au backlog.
