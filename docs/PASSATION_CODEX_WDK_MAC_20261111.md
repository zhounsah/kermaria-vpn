
# PASSATION ├Ç CODEX ÔÇö compilation WDK du pilote NDIS Kermaria 0.8 (MAC configurable)

Date de passation : 11 novembre 2026, Europe/Paris.
**Mission limit├®e ├á la construction WDK et ├á la qualification statique du paquet. Aucune installation de pilote.**

## Sources ├á prendre exactement
- D├®p├┤t local sur RDC-07 : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN`.
- Worktree : `.codex\worktrees\managed-adapters` ; branche `codex/managed-adapters-20261111`.
- **Commit source fig├® : `edfd4d747d112a1c2b5bbc0c4f12590e47646578`**.
- Correctif MAC du client : `82def8f0` ; correctif MAC des routines NDIS : `edfd4d74`.
- Le worktree comporte des modifications NON commit├®es pr├®existantes : ne pas les modifier, ├®craser, ajouter ou inclure au build.
- Le d├®p├┤t GitHub connect├® peut ├¬tre inaccessible depuis ChatGPT ; ne pas supposer que ces commits sont pouss├®s sur le remote.

## Constat technique valid├®
- Les MAC unicast non nulles sont d├®sormais accept├®es, y compris `00FF4BE5D8FC` ; MAC z├®ro et multicast restent refus├®es.
- `windows/driver/tests/test_models.sh` sous WSL Ubuntu-26.04 / GCC 15.2 : **16 tests PASS**, retour 0 (mod├¿les/stubs, pas WDK).
- Source pilote : `windows/driver/KermariaVpnLab.vcxproj` avec `WindowsTargetPlatformVersion=10.0.26100.0` et `PlatformToolset=WindowsKernelModeDriver10.0`.
- La variante attendue est **KermariaVpnLabManagedDataTrial** ; analyser ses propri├®t├®s `KvpLabDataCandidate`, `KvpLabRealDataTrial`, `KvpLabManagedTunnelService` directement dans le projet.
- Une VM `KVP-WDK-BUILD-LAB` existe sur `KERMARIA-SRV-01.home.bzh` ; outil MSBuild pr├®c├®demment relev├® sous `D:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe`.
- La lecture d'un script WDK depuis cette VM a ├®t├® refus├®e par les contr├┤les de s├®curit├® de ChatGPT. **Ne pas contourner ce refus par un autre outil ou une autre identit├®.**

## Travail demand├®
1. Pr├®vol autoris├® en lecture seule : v├®rifier le commit, la variante du projet, les versions WDK/MSBuild et les param├¿tres n├®cessaires, sans lire de secrets.
2. Si une autorisation propre ├á l'environnement Codex permet le build **sans contourner de refus existant**, cr├®er une copie de source distincte depuis le commit exact (p. ex. `git archive`), sans ├®craser l'arbre de compilation pr├®c├®dent.
3. Compiler **Release x64** de `KermariaVpnLabManagedDataTrial` avec les drapeaux coh├®rents du projet ; conserver le journal complet et les codes de sortie.
4. V├®rifier s├®par├®ment INF et packaging : `InfVerif` et `Inf2Cat` si disponibles et autoris├®s ; ├®carter toute fausse preuve de signature Microsoft.
5. Calculer SHA-256 de SYS, INF, CAT, PDB ; indiquer version et origine des binaires, ├®tat de signature, et v├®rifier leur correspondance au commit source.
6. V├®rifier les routines MAC touch├®es : `identity_policy_lab.c`, `kvp_instance_registry_lab.c`, `ndis_attributes_lab.c`, `ndis_oid_lab.c`, ainsi que l'absence de r├¿gle persistante imposant le bit U/L.
7. En cas d'├®chec, corriger uniquement les erreurs de compilation ou tests dans une branche/commit d├®di├®, puis relancer les tests du pilote ; ne pas fusionner vers `main`.
8. Livrer un rapport horodat├®, chemin des fichiers de build, empreintes, codes de sortie exacts, avertissements et statut PASS/FAIL/NOT-RUN de chaque ├®tape.

## Garde-fous imp├®ratifs
- **NE PAS** ex├®cuter DevGen, PnPUtil pour installer, `bcdedit`, des changements Secure Boot/TESTSIGNING, des modifications r├®seau, des changements de MAC de p├®riph├®rique ou des red├®marrages de VM.
- **NE PAS** remplacer `tap0901.sys`, un SYS actuellement charg├®, un INF publi├® ou un CAT existant ; pas de d├®ploiement sur les VM de production.
- **NE PAS** cr├®er ni supprimer de checkpoints, ni faire de sauvegarde NAS suppl├®mentaire.
- **NE PAS** exposer de cl├®s priv├®es, de secrets, de fichiers de credentials ou de certificats priv├®s dans les journaux ni dans Git.
- **NE PAS** contourner un refus d'outil ou une approbation de s├®curit├® ; si une op├®ration est refus├®e, consigner l'├®tape en `BLOCKED` et continuer uniquement sur les validations permises.
- Ne pas supposer que le pilote est fonctionnel parce qu'il compile ou que PnP affiche `OK` : **la recette L2/L3 native reste une t├óche ult├®rieure et distincte**.

## Crit├¿re d'acceptation
Le travail WDK est consid├®r├® termin├® seulement si Release x64, InfVerif et Inf2Cat r├®ussissent sur le **m├¬me commit source**, avec preuves v├®rifiables, et sans modifier une VM de test/production ni ses protections.
├Ç d├®faut, fournir un rapport de blocage pr├®cis, sans annoncer une qualification fonctionnelle.
