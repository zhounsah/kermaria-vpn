# Revue finale des correctifs — moteur commercial / AD

No findings. Aucun P1/P2 confirmé restant dans les correctifs et le parcours de préparation / installation / bootstrap relus.

Relecture statique du 17 novembre 2026, racine officielle sur `main`, HEAD `7e7101ef17860ff020f7896f411ee6baa4370356`, avec modifications locales et nouveaux fichiers non suivis. Cette version remplace les constats intermédiaires du présent rapport selon les correctifs observés et les décisions explicites du demandeur.

## Résolution des constats précédents

- **DTO historique rétabli** : `crates/kvp-server/src/status.rs`, fonction `effective_sessions`, émet exactement les anciens champs pour les modes autres que `COMMERCIAL` et conserve le nouveau contrat d’identité pour le commercial. L’ancien lecteur strict de sessions à certificat reste compatible sur ce point.
- **PKI cliente optionnelle câblée** : le wizard transmet CA/CRL à `EnginePreparationApi`, `EngineProvisionApi` accepte et vérifie les matériaux, puis `commercial.rs` les lit et les transmet à `directory_tls::Endpoint::bind`. Quand cette option est activée, le vérificateur TLS exige le certificat client et applique le contrôle CRL avec expiration ; sans cette option, le parcours AD reste disponible sans certificat client. AD puis autorisation signée du SID/hub/mode restent obligatoires dans le nouveau commercial. Aucun mode commercial KVP3 à certificat seul n’est revendiqué ; le chemin historique est conservé.
- **Nonces : décision acceptée** : plafond strict de 16 384 par durée de vie du processus, refus des nouvelles admissions à saturation et redémarrage contrôlé. Ce comportement explicitement accepté est retiré des défauts. Aucune persistance du cache au-delà du processus n’est revendiquée.
- **Wizard restaurable** : lecture initiale et relecture explicite de `GET /api/v1/engine-setup/provision/info`, vérification de propriété avant reprise des actions, état indéterminé en cas d’échec. Le motif reste éditable hors du formulaire désactivé après installation.
- **Organisation incompatible refusée en amont** : `EnginePreparationApi` rejette les identifiants incompatibles avec Rust avant les écritures de préparation.
- **Empreintes normalisées** : les deux empreintes de confiance sont converties en minuscules avant sérialisation ; les empreintes du certificat serveur et du broker le sont également.

## Installation vierge et bootstrap : ordre relu

1. Le setup crée le stockage machine privé avec propriétaire commun Administrateurs/SYSTEM. La préparation exige une organisation et une configuration AD explicites ainsi que les matériaux de politique signée et le certificat public serveur ; elle crée clé de journal, journaux vides, jetons distincts de lecture/contrôle et fichier listeners correspondant au point d’écoute choisi. Les journaux vides sont compatibles avec les lecteurs Rust relus.
2. Le précontrôle `EngineSource` exige les matériaux existants et protégés, sans exiger prématurément le jeton du broker que l’installation doit créer. L’installation refuse service ou fichiers d’exploitation déjà présents.
3. L’installation écrit le jeton du broker de 64 caractères et la configuration moteur protégée **avant** son appel à `--check-config`. À ce stade les chemins nécessaires à la vérification Rust sont présents. Le mode `--check-config` commercial retourne avant CNG et ouverture des écouteurs.
4. Après ce contrôle, elle écrit configuration du pipe, configuration de l’hôte et marqueur de propriété avec empreintes ; elle revérifie le payload puis crée explicitement le service LocalSystem à démarrage manuel, arrêté. Aucune tentative de démarrage automatique ni création d’objet métier n’a été relevée dans ce parcours.
5. Le démarrage explicite vérifie la propriété et le payload. L’hôte contrôle manifeste signé, binaire et configuration, lance le moteur avec `--run-service` et attend son événement READY. Le moteur ouvre la source de politique, l’identité CNG, TLS et le contrôle avant cet événement ; l’API sonde ensuite les sessions avec le jeton de contrôle et distingue `engineVerified` de l’état SCM.

## Portée de la conclusion

Lecture du code uniquement : aucun test, compilation, accès réseau ou démarrage de service exécuté par le reviewer. L’absence de constat restant dans cette relecture ciblée ne qualifie ni une installation Windows réelle, ni le tunnel, ni du trafic de bout en bout. Les contrôles de processus sont évalués sous les hypothèses explicites de confiance Administrateur local/SYSTEM et de MSI signé avant démarrage SCM ; aucune attestation des pages mémoire n’est revendiquée. Les garanties d’effacement intégral des chaînes managées de mot de passe ne sont pas établies par cette lecture.

Seul ce rapport a été modifié par le reviewer ; aucun source produit ni commit créé.

Dernier complément avant gel : `server/web/src/EngineConnectionWizard.tsx:100` transmet désormais la fermeture du wizard enfant directement au `onClose` parent ; il ne relance pas `inspect`, ce qui supprime la boucle de réouverture commerciale. Aucun défaut critique supplémentaire confirmé dans cette vérification. Le demandeur signale des builds API .NET sans avertissement ni erreur et Web réussis ; ces résultats proviennent des workers et n’ont pas été exécutés ni vérifiés par le reviewer.
