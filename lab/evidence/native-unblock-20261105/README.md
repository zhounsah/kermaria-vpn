# Preuves natives du 5 novembre 2026

Tous les JSON ciblent la VM `f3449f28-bf6d-44e1-9041-d376dcfae087`. Ils ne contiennent ni mot de passe ni clé privée. `Utc` est en UTC ; `CreationTime` Hyper-V inclut son décalage local.

| Fichier | Portée |
| --- | --- |
| `preflight.json` | Identité, switch privé, Secure Boot/vTPM, fichier unattend présent, routes et pipe initial. |
| `rotation-action.json`, `rotation-verified.json` | Rotation et authentifications séparées nouveau/ancien compte. |
| `rotated-checkpoint.json`, `post-rotation-start.json` | Checkpoint VM arrêtée et témoin créé ensuite. |
| `rotated-restore-action.json`, `restore-auth-diagnostic.json` | Restauration exercée : témoin absent, nouveau compte accepté, ancien refusé. Le premier contrôle durant le démarrage avait expiré. |
| `old-checkpoint-retirement.json` | Ancien checkpoint absent, nouveau checkpoint seul restant. |
| `post-restore-service.json`, `scm-restored.json` | Service manuel arrêté après restauration, puis relancé ; pipe lecture seule présent, pipe pilote absent. Le premier fichier recherchait un nom de service erroné et ne prouve pas l'absence d'installation. |
| `pki-manifest-inventory.json` | Aucun manifeste ni certificat Kermaria dans les magasins inspectés. |
| `driver-readonly.json`, `catalog-signer.json` | Empreintes du paquet, catalogue auto-signé non approuvé, Secure Boot et zéro miniport PnP. |

Le contrôle automatique a refusé la suppression de l'ancien fichier d'identifiant DPAPI de l'hôte (`blocked by policy`). Le fichier `C:\Windows\Panther\unattend.xml` demeure aussi présent après un refus antérieur. Aucun refus n'a été contourné. Le checkpoint initial, lui, a été retiré après vérification du nouveau point de retour.
