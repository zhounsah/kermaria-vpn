# Parcours navigateur d’administration — LAB_ONLY

Campagne locale du 31 octobre 2026 sur le commit `3c0a451` : Chrome headless et Playwright, fenêtre 1280 × 800, console Vite et API .NET Windows, moteur Rust WSL. Les trois écouteurs étaient liés à `127.0.0.1`. La politique Ed25519, les certificats et les quatre jetons distincts étaient éphémères. Aucun service HOME.BZH ni matériel réseau n’a été modifié.

| Vérification | Observation |
| --- | --- |
| Page | Titre « Kermaria VPN — Administration LAB », console française et moteur disponible. |
| Administrateur | Saisie et clic dans la console : création du hub `hub-phase8-web`, réponse 201 et message de confirmation ; [capture](admin-created.png). |
| Moteur | Relecture authentifiée du statut interne : hub présent et zéro port. |
| Auditeur | Saisie et clic dans la console : tentative de création refusée 403, message de refus visible et hub refusé absent du statut moteur ; [capture](auditor-denied.png). |
| Organisation étrangère | Requête HTTP directe au statut moteur depuis le client Playwright avec `org-other` : 403. Ce contrôle ne constitue pas une interaction dans l’interface de la console. |
| Console navigateur | Aucune exception de page. Une erreur console liée à une réponse 403 a été observée ; texte expurgé dans [les résultats](results.json). |
| Réseau navigateur | Un événement `requestfailed` pour `POST /api/v1/engine/hubs` avec `net::ERR_ABORTED` est observé. Sa cause et son association précise à une des deux soumissions ne sont pas établies. Les réponses 201 et 403 et les états moteur décrits ci-dessus ont néanmoins été observés. |

Le [script Playwright](../../tester-admin-phase8-web.cjs) ne contient aucun jeton. Les captures et résultats ont été examinés : ils ne contiennent ni jeton ni clé privée. Les processus de laboratoire ont été arrêtés, les ports vérifiés fermés et les fixtures temporaires supprimées. Les résultats ne démontrent pas une installation Windows Server, la migration d’un hub, la gestion Web des ports/ACL signés ni un fonctionnement en production.
