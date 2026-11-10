# Preuves du lot transports — 10 novembre 2026

**NO GO fonctionnel : recette VPN finale non exécutée ; 100 Mbit/s reçus dans chacun des deux sens non prouvés.**

Le [rapport d'intégration](../../../docs/INTEGRATION_TRANSPORTS_20261110.md) décrit les modifications et les limites. La base est RC2 `408486fa` ; les fichiers de ce dossier sont des preuves de compilation, de refus d'exécution et de retrait des ressources, pas des captures d'un tunnel.

## Index

- `execution-refusal.json` : refus avant création du processus de transfert SSH et connexion, motif exact `blocked by policy`, sans commande ou clé copiée.
- `subagents.json` : modèle `gpt-6.1-terra` relevé dans les contextes des trois sous-agents.
- `controle-reseau-v213-public.json` : identité de la VM relais vérifiée et absence de la carte, IP et route temporaires.
- `execution-policy-public.json` : écart du lanceur `-ExecutionPolicy Bypass`, portée Process, processus absent lors du contrôle ; baseline persistante avant lancement inconnue.
- `etat-avant-nettoyage-20261110.json`, `etat-final-nettoyage-20261110.json` : lorsqu'ils sont présents, copies des relevés publics conservés sur F: concernant les trois VM neuves, le switch et la carte temporaire. Les images et disques sont préservés sur F:.
- `build-rust-release-final.log`, `check-all-targets-final.log` : workspace Windows Release et compilation de toutes les cibles sans exécuter les tests.
- `build-linux-static-final.log` : reconstruction des deux binaires Linux Release statiques.
- `build-final-*.log`, `build-active-ui-final.log`, `build-l3-test-sources-final.log` : builds .NET réels. Les projets de tests sont compilés, pas exécutés.
- `final-control-api-build.log`, `final-wrapper-*-build.log`, `final-web-build.log` : builds API, wrappers et TypeScript/Vite.
- `build-rust-01.log`, `build-linux-release-01.log` : échecs conservés — mauvais emplacement initial du linker puis disque WSL saturé. Le linker réel et des répertoires de sortie sous C: ont permis les builds suivants.

Aucune suite Rust/.NET/Web n'a été exécutée. Des contrôles synthétiques du collecteur PCAP ont été effectués pendant sa préparation ; ils ne valident ni VPN, ni débit, ni captures réelles. Aucun GO ne découle d'une compilation.

Le manifeste et le diff livrés hors dépôt dans le répertoire du run donnent les empreintes des binaires et le commit de code. Ils ne sont ni une signature de provenance ni un paquet déclaré installable.


Les lignes blanches du journal d'échec `build-linux-release-01.log` sont normalisées pour le contrôle de whitespace Git ; le journal brut reste dans le répertoire du run hors dépôt. Les retours forcés Markdown de la copie du contrat sont écrits avec un antislash plutôt que deux espaces. Le fichier utilisateur original sur `main` est inchangé (SHA-256 `A721B545D1E6FCCFF8E4D7A45F37CA0EAECB486B5B99D95489D68BDA2A86E401`).
