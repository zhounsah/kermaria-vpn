# Planification consultative dans Diagnostics

Le formulaire est réservé au rôle administrateur disposant de `engine.provider.plan`. L'opérateur choisit explicitement une session authentifiée renvoyée pour son organisation. Le droit L3 correspondant est lu auprès du moteur via l'API ; ses routes et suffixes DNS doivent tous être confirmés. Le fournisseur et le motif sont saisis explicitement. Les protocoles non pris en charge et tout inventaire avec repli sont refusés.

Avant l'envoi, le client relit la liste et le droit, vérifie la cible et le certificat, la génération, la révision, l'empreinte SHA-256 du document de politique et les valeurs L3 ; une modification du contexte annule la demande. Il transmet la cible exacte ainsi que les routes et suffixes confirmés, avec CSRF et clé d'idempotence. Ces contrôles côté navigateur ne remplacent pas la validation et la signature vérifiées par le moteur : seul le serveur peut contrôler l'état courant au moment du traitement.

Le résultat actuel `503` signifie que la planification est indisponible faute d'autorité OS ; il ne prouve aucune connexion ni activation. Les tests HTTP et navigateur utilisent exclusivement des données simulées LAB_ONLY et ne constituent pas une preuve d'exécution ou de connectivité native.

Dans `server/web`, lancer `npm test` et `npm run build`. Le test navigateur facultatif `node --test tests/provider-plan.browser.test.mjs` requiert `KVP_PLAYWRIGHT_MODULE` (chemin absolu vers le module Playwright) et éventuellement `KVP_BROWSER_EXE` (navigateur local). `KVP_PLAN_SCREENSHOT` permet de choisir un chemin de capture hors dépôt.
