# Installateurs candidats — 17 novembre 2026

Sources : commit `70c04070f784bf718e216f5686cf7f34ce6bd629`, branche officielle `main`. Les modifications préexistantes de backlog et d’état sont préservées ; leur patch possède toujours SHA-256 `BFC4A037F1B81EA446C58D402CB5C103D33A7FAEA78967A36BDFA779533DC893`.

| Livrable local dans Releases/ | SHA-256 |
| --- | --- |
| Kermaria-VPN-Server-1.0.11-x64.msi | 40CB8D8386672AB0385AF823C7D7AC0EDA7012D445125F6EAEABF8DDCD88B009 |
| Kermaria-VPN-Client-1.0.2-x64.msi | C9DD81E3A1A7AE939024C0FED77A77931AEF785C61A47DA553F9F15B5DFB026F |

Les signatures Authenticode sont valides sur le poste de construction avec la PKI interne existante ; il ne s’agit pas d’une signature commerciale publique et neutre. Aucune clé privée exportée.

Serveur : 1 508 fichiers inspectés dans les tables MSI ; helper d’autorité, moteur et composant de mise à jour réduit présents. Installation EMPTY, admission DENY, seul service de gestion déclaré en démarrage manuel, aucune action de démarrage de service dans ServiceControl. Le moteur est créé uniquement par le parcours explicite d’administration.

Client : contrôle structurel MSI réussi, audit des motifs connus du payload avant signature : 1 110 fichiers, zéro occurrence. Ces contrôles ne prouvent ni une neutralité sémantique universelle ni une installation native. Le manifeste conserve CandidateShippingState/qualificationStatus NO_GO et l’updater désactivé/non qualifié.

Les deux premiers essais d’empaquetage se sont arrêtés avant création d’un paquet : PATH Python incorrect ; une relance client a aussi refusé le répertoire artifacts déjà utilisé. Les constructions finales ont utilisé des répertoires neufs et le vrai chemin Python, sans assouplir les contrôles. Les sorties temporaires identifiées restent conservées ; le nettoyage précédemment refusé par la politique n’a pas été contourné.

Aucune mise à niveau SRV-25 exécutée. La revue automatique a rejeté la préparation de la maintenance avant exécution (blocked by policy). La capture opérationnelle disponible reste celle de 1.0.9 avant changement. TLS/mTLS natif, session authentifiée, trafic L2/L3, reprise après coupure, HA et livraison de mises à jour restent non qualifiés. Les MSI ne clôturent pas la mission.

## Audit du serveur signé

Audit brut : FAIL, 1 508 fichiers, 38 occurrences de motifs internes. La classification par offsets PE situe toutes les occurrences dans les tables de certificats Authenticode ou le conteneur CMS détaché, zéro occurrence hors de ces zones pour les motifs recherchés. Le résultat brut n’a pas été transformé en PASS. La distribution garde des références à la PKI interne de signature et n’est donc pas déclarée commercialement neutre ; voir les deux rapports JSON joints.
