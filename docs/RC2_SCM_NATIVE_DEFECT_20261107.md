# RC2 — défaut natif SCM de l'updater, 7 novembre 2026

## Défaut reproductible

Sur le clone `KVP-RC2-MSI-QUAL-CLONE-20261107` (ID Hyper-V `a7dc1752-04e2-4854-9e35-e293e7ba4345`), une sonde autonome issue de la source RC2 a échoué **avant** toute transition avec `Service VPN non possédé par ce MSI`. L'agent était réellement `Stopped/Manual`, son `ImagePath` exact était `"C:\Program Files\Kermaria VPN LAB_ONLY\agent\Kermaria.Agent.exe" --service-lab-pilot`, son type SCM `WIN32_OWN_PROCESS` et son marqueur MSI HKLM `Shortcut` entier `1`. Le produit installé était toujours 0.1.5. Aucun marqueur de maintenance n'a été créé.

Le P/Invoke `QueryServiceConfig` dans `LabMaintenance` et `UpdateHealth` n'indiquait pas de variante Unicode, alors que le pointeur de chemin était décodé en UTF-16. Les déclarations ciblent maintenant explicitement `QueryServiceConfigW`. La source du MSI 0.1.5 (`c3ac2bd`) et celle du MSI signé 0.1.6 (`3d81512`) contiennent les anciennes déclarations. **Le client 0.1.5 installé ne peut donc pas être considéré apte à la première mise à jour automatique. Le MSI 0.1.6 signé précédemment n'est pas une candidate utilisable pour cette recette.** Il reste conservé comme artefact historique, sans publication.

## Recette native ciblée

Une première sonde corrigée a franchi le contrôle de propriété SCM, puis s'est arrêtée sur `Requested registry access is not allowed` lors de la lecture PnP sous `HKLM\SYSTEM\CurrentControlSet\Enum` par le compte administrateur invité. Cet échec n'a modifié ni le mode de démarrage, ni le marqueur. La sonde finale se limite donc à `AgentMaintenanceLease` avec les vrais appels SCM ; le miniport a été contrôlé séparément comme `Disconnected`. Elle n'affaiblit pas le garde PnP du produit, qui s'exécutera normalement sous LocalSystem et reste à qualifier dans ce contexte.

L'exécutable de sonde finale, SHA-256 `7162D8A0F9395E6D8E602A45C896FA07C795FC888D60C04474409756A5561977`, a été comparé après transfert hôte puis invité. Il exige `KVPN_NATIVE_MAINTENANCE_PROBE=LAB_ONLY`, le nom Windows exact `KVP-P10-NDISQ1`, un seul produit 0.1.5, l'absence de configuration update et de transaction en cours, ainsi que le répertoire protégé réel. Son exécution a rendu `0` et :

- `PASS_NATIVE_SCM_MAINTENANCE_SUCCESS` : passage `Manual` → `Disabled`, marqueur protégé, puis retour `Manual` ;
- `PASS_NATIVE_SCM_MAINTENANCE_FAILURE` : exception contrôlée pendant le bail, puis retour `Manual` ;
- `PASS_NATIVE_SCM_MAINTENANCE_PARTIAL_FAILURE` : erreur simulée **après changement SCM réel**, restauration contrôlée du mode initial.

Après l'essai : agent `Stopped/Manual`, updater `Running`, miniport `Disconnected`, aucun marqueur de maintenance et aucun MSI lancé. `dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release --no-restore` réussit localement après correction. La sonde ne démontre ni le helper complet sous LocalSystem, ni une installation ou un rollback produit.

## Conséquence pour la première livraison

Le défaut dans l'updater 0.1.5 est antérieur au polling : sa vérification de maintenance échoue avant de réserver ou télécharger un ordre. Une publication serveur ne le corrigera pas. Il faut une **mise à niveau de bootstrap contrôlée** du clone vers un MSI incluant le correctif, avec preuve native de version, de services et de données préservées, puis une version strictement supérieure distincte pour la première mise à jour automatique réseau. Cette étape de bootstrap ne vaut pas la preuve de distribution. Ne pas remplacer des DLL MSI en place ou altérer le service pour contourner ce défaut.

La récupération automatique du **produit** après un échec MSI reste distincte de cette restauration SCM. Windows Installer possède un rollback transactionnel, mais le client actuel ne prouve pas que l'ancienne version et ses composants sont revenus après chaque code d'échec ; il ne doit pas déclarer cette récupération sans observation native corrélée. Aucun GO RC2.
