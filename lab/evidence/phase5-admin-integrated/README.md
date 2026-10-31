# Administration intégrée — preuve phase 5, LAB_ONLY

Le 31 octobre 2026, la création de hub a été rejouée depuis la console Web avec le commit intégré `fa086d3db40a88c33a919cdb50c99fc6aa4b10bd`. Le serveur `kvp-server-lab` Linux WSL a été recompilé depuis ces sources ; son SHA-256 était `6f5163d2da16433cd1774a87ba6b8b2c2f3aac2f804cae2cc99aa4f8479587b5`.

La fixture générée par `generer-identites-lab.py --routed` comprenait une politique signée v2 avec une section `router` ; le démarrage a utilisé le fichier de clé `KVPN_LAB_POLICY_JOURNAL_KEY`. La console Vite et l’API .NET tournaient sous Windows. Les écouteurs QUIC et HTTP étaient tous liés à `127.0.0.1`. Cette campagne ne mesure pas le trafic L3.

| Vérification | Résultat |
|---|---|
| Console → API → moteur : création du hub vide | HTTP 201, hub visible dans [la capture](web.png) et dans le statut du moteur, zéro port. |
| Reprise identique | HTTP 200. |
| Même clé, contenu modifié | HTTP 409. |
| Commande avec le rôle auditeur | HTTP 403. |
| Redémarrage du serveur et relecture par l’API | Hub reconstruit, zéro port, avec les mêmes journaux de politique et de contrôle. |
| Interface | Bascule français/anglais et absence d’erreur console vérifiées par Playwright. |

Les [résultats structurés](results.json) proviennent du [script de campagne](../../tester-admin-web.cjs), avec un identifiant de hub de laboratoire nouveau. La capture et les résultats ne contiennent ni jeton ni clé privée. Le serveur, l’API et Vite ont été arrêtés après l’essai ; les ports de test étaient fermés au contrôle final et la fixture temporaire contenant les clés a été supprimée.

Le hub demeure vide : la politique signée est seule autorité pour les ports et ACL, et l'intégration refuse désormais qu'une révision de politique revendique l'identifiant d'un hub administratif persistant. La promotion ou suppression de ce hub nécessite un contrat de migration encore non développé. Cette preuve ne qualifie ni la production ni Windows Server ; le stockage de contrôle Windows reste non développé.
