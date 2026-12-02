# Chantier site-à-site — suivi du 2 décembre 2026

Base : `ff0c7375`, branche `feature/site-to-site`. Ce suivi concerne une qualification ; il n'autorise aucun déploiement en production.

| Domaine | Verdict | État et preuve |
|---|---|---|
| Plans et client VICI | PARTIAL | Le 2 décembre, `cargo test -p kvp-ipsec --locked` sous Windows : 21 tests réussis, sorties dans un répertoire de compilation propre au chantier. Tests locaux ; aucune négociation native ni trafic démontré. |
| Moteur Windows, IKEv1/v2, PSK/certificats et plusieurs tunnels | PARTIAL | La lecture du code montre un seul `intent.json` et un profil local limité à IKEv1, PSK, un préfixe par côté et mode politiques ; IKEv2 et certificats sont refusés dans ce chemin. Recette native indépendante non exécutée. Le runtime utilise un chargement global `--load-all --clear` ; la coexistence avec des baux VICI n'est pas établie. |
| Banc Windows/Linux et interopérabilité | NOT RUN | Inventaire SRV-01 en lecture seule : mémoire libre environ 57,7 Gio à 16:20 UTC ; ressources variables. Les VM et commutateurs SSL-P0 et les VM V213 sont exclus. Les noms et le budget proposés ont été communiqués au chantier SSL ; images, licences, accès et capacité au moment du lancement restent à vérifier. Aucun banc créé. |
| Console, API et état moteur | PARTIAL | Sur fixture API, les révisions JSON invalides renvoient 400 et une révision périmée renvoie 409. `dotnet build server/control-api/CommercialPolicyAuthoring.Tests/CommercialPolicyAuthoring.Tests.csproj --artifacts-path .build-ipsec-dotnet` : 0 erreur, 0 avertissement ; l'exécution de la DLL produite a réussi les fixtures API site-à-site et de sous-réseaux. Le validateur API est injecté. Le spécialiste rapporte une compilation TypeScript/Vite réussie ; interface interactive et moteur réels non exercés. Un état enregistré ne vaut pas preuve de SA. |
| Sécurité, résilience, maintenance MSI | NOT RUN | Tests natifs et scénarios de refus, restauration, renouvellement et maintenance à réaliser. |
| Coexistence SSL et IPsec | NOT RUN | À coordonner avec LEAD-SSL après disponibilité des deux chantiers. |
| Candidat MSI et signature | NOT RUN | Versions 1.0.56 serveur et 1.0.18 client proposées uniquement ; aucune réservation ni construction. |

Le banc envisagé comporte `KVP-IPSEC-S2S-WINDOWS`, `KVP-IPSEC-S2S-LINUX` et les commutateurs privés `KVP-IPSEC-S2S-WAN`, `KVP-IPSEC-S2S-LAN-A` et `KVP-IPSEC-S2S-LAN-B`. Ces noms sont une proposition de travail, pas une preuve de création. Un pair Linux configuré d'après les paramètres documentés de la Livebox constitue une simulation, pas une recette sur l'appareil physique.

Le chantier SSL a confirmé l'absence de conflit identifié sur ces noms et son accord de coordination pour le budget initial de 6 Gio, sous réserve d'un prévol réel. Des ISO Windows Server et Ubuntu existent sur SRV-01 ; leur intégrité, l'installation Linux hors ligne, les licences et les accès invités restent à vérifier. Les supports d'anciens laboratoires identifiés ne sont pas promus en images de ce banc.

Les essais historiques et les exigences ne sont pas assimilés à une qualification actuelle. Aucun changement de production, de Livebox, de V213 ni de checkpoint n'est autorisé par cette campagne.

## Observation d'associations : défaut corrigé sur fixture

Le parseur de sortie `--list-sas` pouvait associer l'en-tête IKE d'un tunnel avec un enfant d'un autre, ou des sélecteurs répartis entre deux enfants. Deux fixtures ont d'abord échoué en signalant à tort l'état « établi ». Le correctif borne l'analyse à l'association IKE et à l'enfant courants ; les deux refus et les cas positifs ont ensuite réussi dans `CommercialPolicyAuthoring.Tests` (build sans erreur ni avertissement, exécution exit 0). Cette vérification utilise des textes de fixture ; la sortie du démon et les associations réelles restent à qualifier sur le banc.

Le calcul SHA-256 du média Windows sur SRV-01 a dépassé le délai de la passerelle ; aucun résultat n'a été reçu. L'intégrité du média demeure donc non vérifiée pour cette campagne.
