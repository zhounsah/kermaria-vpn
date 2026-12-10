# DEV2 — contrôle du démarrage à deux racines, 10 décembre 2026

Source extraite de `3596154ff4dbc6733b3399627e27f722290f91e8`, archive source SHA-256 `FEC2FE2E66722A0F72378903E3DB6882DFCA70B53F43ADD6FCEBFF6B2F6ED25D`. .NET 10.0.403, Release. Seuls le point d’entrée de tests et `Dev2SplitRootEvidence.cs` diffèrent dans cet arbre isolé. Aucun code produit modifié.

| Vérification locale | Résultat |
|---|---|
| Compilation Release du projet CommercialPolicyAuthoring.Tests | Code 0, 0 erreur, 0 avertissement |
| `--dev2-exact-split-root` avec ZIP et manifestes épinglés | Code 0. Le prédicat de production refuse les manifestes exacts et accepte les deux contrôles positifs, inventaire identique et variante synthétique DLL seule. |
| `--automatic-renewal-settings` | Code 0. Refus du binaire différent, de la dépendance modifiée et de l’ACL inscriptible. Contrôles de reprise et de délégation existants passés. |

| Rôle | SHA-256 ZIP | SHA-256 manifeste |
|---|---|---|
| Moteur | `9EF660403F7ABA40278EEDCDF32FF43DD7C7E16DF9B3970DCCE20BA5CB25047C` | `3C07F2E75A726E5F0A5986F3AD95413259D318F0D555B9C810C55E28B0FE9DED` |
| Gestion | `E4288B51C84CEFF924BC7DF5C82CA5636CA95E40E992BB56D2F24AC6CDD06973` | `E8B33580BABDBA61A4798C8AD92344C8A0A983750165893CB795E6110767B434` |

Les deux manifestes déclarent 1.0.62, le même commit `4ddddd289aba064e0725ce4e91acf96f1449082c` et 2 392 fichiers. Les seules différences d’inventaire sont `api/Kermaria.ControlApi.dll` et `site-to-site/Kermaria.SiteIpsec.exe`.

`StartOwnedEngine` vérifie les droits confirmés et SCM arrêté, puis passe à `RefreshInstalledPackage` le paquet issu de `VerifyPayload`, ancré sur le processus de gestion. `RefreshInstalledPackage` vérifie d’abord que le host calculé correspond à la commande du moteur détenu, d’où `service_identity_changed` sur les deux racines DEV2. Le résolveur de reprise après expiration sait attester un paquet moteur distinct depuis le marqueur et le manifeste épinglé, puis impose `VerifyRecoveryReleasePair`. Cette dernière vérification refuse le second écart. `provision/restart` vérifie également la racine de gestion et exige un moteur déjà démarré.

La simple résolution depuis le manifeste détenu ne lie pas le paquet de gestion et le paquet moteur comme unité autorisée. Garder la vérification d’équivalence préserve la décision de refus de l’exécutable divergent. Le mainteneur LAB peut vérifier un plan exact de placement et de retour à deux rôles. Le démarrage standard ne lit pas cette autorisation scellée et résolue. Son usage par le démarrage exigerait un contrat séparément approuvé, lié aux deux manifestes, au signataire, aux liaisons et au plan précis, avec vérification des ACL, de la révocation et des droits confirmés. Un paquet commun requalifié serait une autre option de maintenance, dont les captures et l’isolement WFP devraient être réétablis.

La fixture lit les archives et appelle le prédicat d’inventaire de production. Elle ne refait pas la confiance en ligne sous LocalSystem, le placement, le lancement SCM ou l’observation IPC. Aucun appel de service, aucun accès VM et aucune mutation du réseau ou des binaires installés.
