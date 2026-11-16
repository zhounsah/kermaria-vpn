# Kermaria VPN {{VERSION}} — qualification

**Décision : PRODUCTION_NO_GO. Livraison canonique pour qualification, pas publication de production.** Source appariée : `{{SOURCE_COMMIT}}`. Les noms commerciaux sont des alias de fichiers vérifiés octet pour octet ; les statuts et gardes des paquets ne sont pas changés. La signature du manifeste atteste l'intégrité de cet ensemble et de cette décision ; elle n'accorde pas une autorisation d'admission.

| Contrôle | Statut | Portée / action restante |
| --- | --- | --- |
{{GATE_TABLE}}

Seuls les contrôles décrits dans la matrice ci-dessus constituent les résultats de ce dossier de qualification. Les références et empreintes de preuves sont dans le manifeste ; les preuves complètes restent dans l'historique source. La qualification concerne les sources/paquets identifiés par chaque preuve ; un rebuild ultérieur n'hérite pas automatiquement d'un PASS natif. Une fixture de laboratoire ne constitue jamais une politique de production.

La signature actuelle provient d'une PKI interne de qualification : elle ne démontre ni confiance d'éditeur public, ni réputation de distribution, ni horodatage commercial durable. Aucun ajout d'autorité, renouvellement de certificat ou changement de révocation n'est réalisé par la publication. Les scans de neutralité effectués avant signature ne portent pas les mêmes hashes que les PE après Authenticode ; leurs résultats doivent être attribués au stade pré-signature. Les hashes de livraison portent sur les fichiers signés finaux.

Le garde de production conserve ses exigences : inventaire, sauvegarde/restauration, cycle natif sur clone, identité CNG/CRL, politique autorisée, TLS et L3 natifs, compatibilité rollback/données, accès hors bande, sources propres, retrait historique contrôlé, état préservé, isolation de famille MSI et provenance. Le serveur exige en plus une coexistence d'endpoint prouvée. Aucun de ces reçus de bascule n'est inclus, fabriqué ou déduit d'une permission de laboratoire.

Pour lever le blocage client : fournir une cible Windows 11 isolée, identifiée et explicitement autorisée, puis exécuter installation, repair, upgrade, désinstallation et rollback avec données conservées. Pour la production : qualifier ces cycles et la coexistence, établir une signature d'éditeur public adaptée à la distribution, provisionner la politique réelle et son checkpoint indépendant, puis obtenir les autorisations de déploiement distinctes. La livraison ne déploie rien et ne crée aucun objet métier.
