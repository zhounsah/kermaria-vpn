# Pipeline de mise à jour ciblée LAB_ONLY

Le service client peut préparer un ordre ciblé et confier son installation à un helper indépendant. Cette capacité est expérimentale, activée seulement par configuration explicite `LAB_ONLY` et non qualifiée en VM. La branche serveur `codex/rc2-admin-update-20261107` au commit `164bf36` n'émet pas encore d'ordre : `GET /machine/v1/updates/poll` renvoie `503`. Le catalogue et les résultats exigent en outre une politique machine signée et fraîche ; aucun cycle réel n'est démontré.

## Configuration

Provisionner le répertoire `%ProgramData%\KermariaVPN\Update` et ses ancêtres selon `ProtectedDirectory`. Le fichier `update-config.json` et le journal d'ordre restent requis comme décrit dans `CONTRAT_PROPOSE.md`. Son `endpoint` doit être le point de polling HTTPS sur la même origine que le catalogue et les résultats. Le certificat client mTLS doit être utilisable par le service ; ses propriétés, la chaîne et la révocation sont vérifiées. Le [contrat de packaging du helper](CONTRAT_PACKAGING_HELPER_LAB.md) précise les chemins et les exigences SCM.

Ajouter `update-pipeline.json`, protégé par les mêmes ACL :

```json
{"schema":"kermaria-update-pipeline-v1","mode":"LAB_ONLY","organization":"org-lab","catalogPublicKey":"<SPKI_P256_BASE64>"}
```

La clé est une clé publique de catalogue explicitement provisionnée. Initialiser une fois le journal d'ordre avec `Kermaria.Update.Service.exe --initialize-journal`, puis le journal de catalogue avec `--initialize-catalog`. L'initialisation du catalogue refuse tout état existant ; ne jamais réinitialiser pour contourner une perte ou une restauration. Préparer les répertoires protégés `ApplyLab`, `ApplyLab\Helper` et `History`, avec leurs ancêtres, propriétaires et ACL conformes. Le service copie le helper installé sous `updater\ApplyLabHelper` vers un instantané immuable dans `ApplyLab\Helper`. Le MSI actuel ne l'installe pas et définit le service update en démarrage manuel : le provisionnement et une politique de démarrage/reprise après reboot doivent être intégrés et qualifiés séparément.

Le contrat actuel du helper impose que `version` dans l'ordre et le catalogue soit aussi la `ProductVersion` MSI, par exemple `0.1.2`. Le serveur au commit `f3eece1` utilise lui aussi des versions MSI canoniques ; une étiquette telle que `0.1.0-rc.2` n'est pas une version MSI et sera refusée. Un contrat signé explicite associant les deux versions serait requis pour distribuer les étiquettes RC sans perdre le contrôle anti-retour arrière.

## Flux et résultats

1. Le service obtient `/machine/v1/updates/catalog` en mTLS, vérifie la signature ECDSA P-256, l'organisation et l'expiration, puis réserve sa révision et l'empreinte exacte de l'enveloppe. Une révision inférieure ou la même révision avec d'autres octets est refusée.
2. Il consulte l'ordre signé, vérifie le destinataire et l'anti-rejeu, et exige une entrée non révoquée du catalogue correspondant exactement à sa version, sa taille, son SHA-256 et sa signature détachée. Il télécharge et revérifie le MSI et son signataire Authenticode épinglé.
3. Sous mutex global, il prépare les fichiers protégés et inscrit un marqueur durable avant de lancer le helper fixe `--auto`. Le service termine ensuite son processus SCM et libère le journal. Un lancement ou une préparation interrompu laisse les fichiers en attente ; aucun second lancement n'est déduit automatiquement d'un état ambigu.
4. Le helper attend la confirmation SCM de l'arrêt, reprend le journal, vérifie le fichier et l'ordre, puis récupère à nouveau le catalogue signé en mTLS juste avant l'installation. Les préconditions de session et de miniport de `../Kermaria.Update.ApplyLab/README.md` restent obligatoires. Il invoque uniquement `msiexec /i <MSI> /qn /norestart`, puis tente de redémarrer le service update. Une erreur avant ou pendant ce redémarrage peut nécessiter une intervention manuelle.
5. Au retour du service, un code MSI non nul est déclaré `failed` ; un code zéro ne permet `installed` qu'après les contrôles MSI, SCM et PnP détaillés dans [SANTE_ET_REPRISE_LAB.md](SANTE_ET_REPRISE_LAB.md). Cette déclaration ne prouve ni connexion VPN, ni préservation des identités, ni trafic. Les états `launching`, reboot requis, version absente ou santé incertaine ne produisent aucun résultat final fictif. Aucun rollback n'est déclenché.
6. Le résultat est persisté avant `POST /machine/v1/updates/results`, avec un `eventId` stable utilisé comme `Idempotency-Key`. Après `503`, coupure ou absence d'accusé, le même corps est rejoué. Seul un `200` est mémorisé comme accusé ; `409` reste indisponible. Après accusé, les fichiers de transaction sont déplacés vers `History/<deploymentId>` en déplaçant le marqueur en dernier. Une interruption de cette étape reprend les déplacements sans répéter MSI.

Le journal et l'accusé dépendent des ACL de la machine et ne sont pas ancrés contre une restauration de disque ou une modification privilégiée. La vérification de certificat et du fichier sur la clone, l'exclusivité du helper, l'accès de Windows Installer au même objet, le redémarrage SCM et la conservation des identités restent à qualifier. Le service VPN doit être arrêté et désactivé avant l'opération ; le MSI peut réactiver son démarrage pendant l'installation. Aucun bail partagé avec l'agent n'empêche un administrateur ou un autre processus privilégié de le démarrer : la recette exige une clone isolée sans autre acteur concurrent.

Les tests automatisés utilisent des doubles pour HTTP, l'installateur, la santé, les ACL et les interruptions ; ils couvrent notamment un catalogue révoqué, l'interdiction de télécharger son paquet, un relais incertain sans relance, un `503` résultat suivi d'un `200` avec le même corps, et la reprise d'un archivage interrompu. Ces tests ne prouvent pas une connexion mTLS réelle, un traitement SCM ou une installation Windows.
