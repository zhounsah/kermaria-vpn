# Nettoyage des sorties du lot 0.8 — 13 novembre 2026

Les sources et les preuves canoniques sont commitées. Le MSI final vérifié est `client-0.8.4/Kermaria-VPN-0.8.4.msi` avec son manifeste/payload. Les sauvegardes d’enrôlement et d’API de laboratoire sont conservées sous ACL restreinte ; les identités et clés privées ne sont pas copiées dans les preuves.

## Retrait VM refusé

Le contrôle automatique a rejeté la suppression récursive des anciennes copies de payload créées par ce lot sur le client Speed8, avec le seul motif retourné `blocked by policy`. La commande a été refusée avant exécution ; ni le déplacement préalable des outils de probe, ni les suppressions n’ont eu lieu. Aucun contournement ni nouvelle tentative d’effacement de ces répertoires.

Les répertoires concernés, sous `C:\LAB_ONLY\speed8-tunnel-20261112`, sont : `v08-web-wpf-51bca6a2`, `v08-msi-c7b9404`, `v08-msi-9a203998`, `v08-msi-final`, `v08-msi-083`, `wpf-proof-msi`, `wpf-proof-enroll`, `wpf-proof-service-patch`, `wpf-proof-stage`, `wpf-proof-dialog`, `agent-reboot-diagnostic`, `agent-reboot-detail`. Les fichiers restent présents. Le dossier `v08-web-wpf-51bca6a2` contient encore le probe fonctionnel utilisé par la recette : ne pas le retirer sans conserver cet outil et ses dépendances ou le reconstruire.

Les services clients actifs utilisent Program Files. Le pair actif utilise le payload qualifié historique `peer-qualified-35542820` et les documents `config-v08-20261113`, à conserver. La tâche ponctuelle UIA et les processus d’écho du lot ont été retirés/arrêtés ; les tâches CRL préexistantes sont conservées.

Le nettoyage local est relevé séparément dans `lab/evidence/v08-web-wpf-20261113/cleanup-local.json` lorsqu’il est exécuté. Le refus du retrait VM ne remet pas en cause la désinstallation/réinstallation native du MSI, qui a été exécutée et prouvée avant cette demande de nettoyage.

## Retrait local également refusé

Le contrôle automatique a aussi rejeté, avant exécution et avec le motif `blocked by policy`, la suppression récursive des seules sorties locales du worktree : `.codex/artifacts` et les répertoires de candidats antérieurs `client-0.8.0`, `client-0.8.1`, `client-0.8.2`, `client-0.8.2-final`, `client-0.8.3`. Aucune suppression n’a été exécutée et le gain d’espace de ce nettoyage est **0 octet**. Inventaire en lecture seule : `cleanup-local.json`.

Le relais Web ponctuel a été arrêté. La commande refusée n’a pas exécuté non plus le retrait de sa copie temporaire du jeton. Le fichier reste uniquement sous `.codex/private-web-qa`, exclu de Git et protégé par une DACL restreinte. Sa valeur n’est pas présente dans les rapports, captures ou preuves commitées. Les sources, preuves canoniques, journaux de validation et le candidat 0.8.4 restent disponibles.
