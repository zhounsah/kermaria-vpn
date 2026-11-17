# Console unifiÃ©e et admission commerciale â€” 17 novembre 2026

Lot de dÃ©veloppement sur la racine officielle `main`. La mission dâ€™Ã©quivalence fonctionnelle SoftEther nâ€™est pas terminÃ©e. Les nouvelles fonctions compilÃ©es ne sont pas une qualification dâ€™installation, de connexion ou de trafic.

## Changements

- Navigation commerciale unifiÃ©e : vue dâ€™ensemble, rÃ©seaux/hubs, utilisateurs/groupes, politiques signÃ©es, sessions, connexions entrantes, protocoles, clients, ports, routage, ponts, RADIUS, HA, diagnostics, mises Ã  jour, certificats, journaux et paramÃ¨tres. FranÃ§ais par dÃ©faut et anglais disponible.
- Observations du moteur lues via API protÃ©gÃ©e ; absence de rÃ©ponse distincte de zÃ©ro. CompatibilitÃ© des anciens DTO et des sessions commerciales AD/certificat `admitted`, L2/L3. Aucune assimilation Ã  du trafic observÃ©.
- Configuration explicite du moteur, sÃ©lection des certificats publics prÃ©sents dans le magasin machine, choix AD sans PKI cliente ou certificat commercial mTLS. Le client demande L2/L3 dans les limites signÃ©es. Aucun hub ni droit mÃ©tier crÃ©Ã© Ã  lâ€™installation.
- Authoring de lâ€™autoritÃ© et des politiques par assistant : signatures existantes Ed25519, stockage privÃ© DPAPI, confirmations liÃ©es Ã  la session et aux empreintes, sÃ©lection des sujets AD ou certificats, ports techniques gÃ©nÃ©rÃ©s et rÃ¨gles explicites. Aucune clÃ© privÃ©e exportÃ©e par lâ€™API.
- Export explicite du profil client, contrÃ´le de son empreinte et inclusion facultative de la racine publique. Exporter ne signifie pas installer ni connecter.
- Renouvellement/rÃ©vocation : publication, confiance et transition moteur confirmÃ©s sÃ©parÃ©ment. La transition revalide la sÃ©lection et le candidat avant lâ€™arrÃªt, interdit un rebind implicite dâ€™ancre/profil et exige plus de 180 secondes de validitÃ© restante. Restauration de configuration uniquement avant tentative de dÃ©marrage du nouveau moteur ; aucun retour arriÃ¨re des journaux anti-rejeu. Les chemins SCM restent Ã  qualifier.
- Admission certificat commerciale KVP5 distincte de KVP4 AD et du protocole historique, sans repli automatique. CA/CRL nÃ©cessaires au mode certificat ; PKI cliente facultative pour AD. Surveillance CA/CRL avec arrÃªt sÃ»r sur erreur, changement ou expiration dÃ©tectÃ©s ; aucune qualification native de ce watcher.
- Import signÃ© de catalogues/paquets de mise Ã  jour dans un magasin commercial isolÃ© ; identitÃ©s dâ€™administrateur et audit compatibles. Inventaire des machines, diffusion et dÃ©ploiement non raccordÃ©s.

## Limites conservÃ©es visibles

HA, RADIUS, pont physique et configuration runtime gÃ©nÃ©rale de routage ne disposent pas encore de parcours commerciaux complets. QUIC est conservÃ© mais non prioritaire ; WSS, proxy, OpenVPN et SSTP ne sont pas qualifiÃ©s. Le cache anti-rejeu bornÃ© Ã  16 384 valeurs refuse les admissions Ã  saturation jusquâ€™au redÃ©marrage contrÃ´lÃ©. L2 Windows nÃ©cessite un adaptateur KVD2 compatible dÃ©jÃ  installÃ©. La signature de distribution existante dÃ©pend de la PKI interne ; elle ne constitue pas une signature commerciale publiquement neutre.

## Preuves et cible rÃ©elle

Les preuves de cette campagne sont dans `docs/evidence/uxui-night-20261117/`. Elles distinguent tests locaux, fixtures et observations de SRV-25. La capture avant montre rÃ©ellement la console 1.0.9 ; aucune capture aprÃ¨s des nouveaux Ã©crans nâ€™a encore Ã©tÃ© obtenue sur une instance opÃ©rationnelle.

SRV-25 est la seule cible demandÃ©e pour la recette. Le prÃ©contrÃ´le a observÃ© MSI 1.0.9 et le service de gestion, sans moteur installÃ© ; TCP 443 est occupÃ© par HTTP.sys/SstpSvc. La sauvegarde privÃ©e de lâ€™installation et de la configuration a Ã©tÃ© vÃ©rifiÃ©e. Lâ€™approbation automatique a refusÃ© la prÃ©paration de lâ€™opÃ©ration de mise Ã  niveau, avant exÃ©cution : aucun nouveau MSI installÃ©, aucun essai VPN natif ni appel AD de cette campagne. Aucun contournement effectuÃ©. SoftEther SRV-24 et les VM de dÃ©veloppement nâ€™ont pas Ã©tÃ© modifiÃ©s.

Le critÃ¨re de rÃ©ussite exige encore les preuves sÃ©parÃ©es TLS/mTLS, identitÃ© authentifiÃ©e, trafic L2/L3, rÃ©vocation/reconnexion et cycle de vie, puis les qualifications propres du HA et des mises Ã  jour. Un MSI signÃ© ou un service Running ne satisfait pas ce critÃ¨re.

## Vérifications locales exécutées

Compilation Web réussie ; 69 tests Web historiques et 32 contrôles de composants réussis, un contrôle HTTP externe non exécuté. API commerciale : 28 requêtes HTTP réelles locales et 7 fixtures strictes de DTO réussies. Construction pure de transition : 12 contrôles réussis. Bibliothèque serveur : 28 tests ; bibliothèque de politique : 12 ; transport : 10 réussis et une fixture PKI absente ; surveillance PKI : 2 fixtures. Compatibilité des acteurs de mise à jour et relecture de son journal testées localement. Les journaux et le reçu `local-validation.json` donnent leurs limites respectives. Aucun de ces résultats ne constitue la recette native demandée sur SRV-25.

## Installateurs candidats

Serveur 1.0.11 et client 1.0.2 générés depuis `70c04070`, copiés dans `Releases/`, empreintes et signatures vérifiées localement. Voir `docs/evidence/uxui-night-20261117/INSTALLERS.md`. Aucune installation de ces versions sur SRV-25 ; aucune nouvelle qualification VPN native.
