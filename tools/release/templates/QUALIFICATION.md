# Kermaria VPN {{VERSION}} — qualification

**Installation logicielle : EMPTY_INSTALLABLE, sans reçu de bascule ni domaine requis. Qualification VPN de production : PRODUCTION_NO_GO tant que les essais et la configuration nécessaires ne sont pas établis.** Source appariée : `{{SOURCE_COMMIT}}`, branche main. La signature de livraison atteste l’intégrité de l’ensemble ; elle ne constitue pas une autorisation d’ouverture VPN.

| Contrôle | Statut | Portée / action restante |
| --- | --- | --- |
{{GATE_TABLE}}

Seuls les contrôles décrits dans cette matrice constituent les résultats de ce dossier. Les références et empreintes de preuves sont dans le manifeste ; les preuves complètes restent dans le dépôt. Un rebuild ne récupère pas automatiquement un PASS natif précédent. Une fixture de laboratoire ne constitue jamais une politique de production.

L’installation vide copie des logiciels et enregistre des services arrêtés, sans créer de configuration métier. Les anciens reçus de bascule d’une infrastructure historique ne sont pas des conditions d’installation. Les contrôles cryptographiques et les autorisations de session restent dans les moteurs d’activation. Aucun grant n’est fourni. Répertoires et identités client sont isolés des instances historiques ; les données sont conservées. L’updater et le chemin Ethernet/pilote LAB ne sont pas qualifiés pour activation dans le client canonique ; aucun pilote NDIS LAB n’est installé.

La signature provient actuellement d’une PKI interne : confiance d’éditeur public, réputation de distribution et horodatage commercial durable ne sont pas qualifiés. Aucune autorité ou clé n’est ajoutée par le MSI. Les scans de neutralité avant signature et les hashes finaux après signature sont attribués séparément. Les sources produit sont commitées et propres ; les éventuelles modifications locales sans rapport sont exclues des builds et fingerprintées sans être déplacées ou embarquées.

Les essais sur Windows Server 2025 hors domaine ne sont pas présentés comme une recette Windows 11. La matrice distingue installation vide, maintenance et VPN. La diffusion publique demande une signature adaptée ; les sessions VPN demandent les profils, politiques et identités administrés appropriés. Ces étapes ne bloquent pas l’installation vide du logiciel par un administrateur local.