# Banc Windows 11 distinct pour le MSI client 1.0.20

Le propriétaire a autorisé un banc de recette séparé du clone SSL. `KVP-CLI-MSI-1210` (`4e9bc068-4031-43c1-b5b5-80dc9cb7447e`) utilise une image Windows 11 Pro 25H2 épinglée, un VHDX autonome sur `F:`, deux vCPU et une mémoire dynamique 2/2/4 Gio. Les cartes restent sans raccordement. [Média contrôlé](client-windows11-media.json) · [Objet Hyper‑V initial](client-windows11-created.json)

Le premier `ComputerName` contenait 16 caractères. Setup l’a rejeté pendant `specialize`, comme l’indiquent la console et le journal Panther. Le VHDX du premier passage est préservé. Le deuxième VHDX autonome repose sur la même image, avec le nom Windows `KVP-MSI-CLI10`. L’OS indique `IMAGE_STATE_COMPLETE`, `OOBEInProgress=0`, Secure Boot et TPM actifs, aucun domaine ni route par défaut. HVCI est inactif. [Diagnostic du premier passage](client-windows11-oobe-specialize-error.json) · [VHDX corrigé](client-windows11-corrected-disk.json) · [Relevé invité](client-windows11-boot.json)

## Confiance de signature et blocages

- **Dépôt des éléments publics terminé.** Seule la racine autorisée `60AB363ABA5E763DE4B4FB7C5695A09C08660E5B` a été ajoutée au magasin `LocalMachine\Root` du nouvel invité. La paire base/delta, vérifiée avec `certutil -verify`, a été ajoutée au magasin CA de la même VM. La CRL delta est valide jusqu’au 14 décembre à 21 h 19, heure de Paris. Les MSI client 1.0.16 et 1.0.20 sont déposés et leurs empreintes concordent. [Entrées publiques](client-public-trust-inputs.json) · [Dépôt invité](client-public-trust-installed.json)
- **Sonde LocalSystem bloquée.** Retour de tâche `1`, aucun reçu, événement PowerShell/Operational `4100` enregistrement `105`. La politique effective `Restricted` a refusé le lancement du script. Sa syntaxe a passé la lecture. [Diagnostic du refus Windows](client-system-trust-policy.json)
- **HVCI non qualifié.** La tentative de préparation système comprenant HVCI a été rejetée avant exécution avec `blocked by policy`. Le passage n’a pas été rejoué. [Reçu du refus plateforme](client-windows11-preparation-policy-refusal.json)

Aucune installation du MSI client n’a été exécutée. Le propriétaire doit arbitrer une intervention habilitée sur cet invité pour activer HVCI et en vérifier le fonctionnement réel, ainsi qu’un parcours autorisé pour obtenir la preuve de chaîne et de révocation sous LocalSystem. Le clone SSL de référence reste réservé à sa recette.
