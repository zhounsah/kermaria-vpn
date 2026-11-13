# Kermaria VPN — service HTTP de CRL

Service .NET 10 autonome, destiné à Windows et exécutable en console ou sous le gestionnaire de services Windows (SCM). Il publie une CRL DER déjà signée. Le renouvellement peut être confié à l'outil PKI local lorsqu'il est explicitement configuré ; il est désactivé par défaut. Aucun service n'est installé ou démarré par la compilation ou les tests.

## Interface

- `GET /crl` par défaut (chemin configurable) : `200 application/pkix-crl` avec les octets DER vérifiés ; `Cache-Control: no-store`.
- `503` sans CRL si lecture, décodage, empreinte, dates, émetteur ou signature échouent. Aucun ancien fichier n'est conservé en mémoire comme solution de repli.
- Journal structuré : alerte toutes les cinq minutes lorsque l'expiration approche et erreur en cas de CRL indisponible ou invalide. Le même contrôle est effectué à chaque requête. Aucun nom de fichier ni contenu de certificat n'est journalisé.

La vérification exige un certificat émetteur DER X.509 épinglé par son SHA-256, actuellement valide et doté de `cRLSign`, et une CRL complète DER avec `thisUpdate` et `nextUpdate` valides, émetteur identique et signature RSA PKCS#1 v1.5 ou ECDSA avec SHA-256/384/512. Les extensions critiques de CRL, les CRL différentielles et les points de distribution à portée limitée sont refusés. Le certificat épinglé constitue l'ancre de confiance locale ; sa chaîne et sa révocation ne sont pas évaluées par ce service. Les clients restent responsables de vérifier la CRL et leurs propres politiques de confiance et de révocation.

## Configuration explicite

Variables d'environnement, configuration .NET habituelle ou arguments de ligne de commande :

| Clé | Rôle |
|---|---|
| `Crl__Path` | Chemin absolu du fichier CRL DER, obligatoire. |
| `Crl__IssuerCertificatePath` | Chemin absolu du certificat public émetteur DER, obligatoire. |
| `Crl__IssuerSha256` | SHA-256 du DER du certificat, 64 caractères hexadécimaux, obligatoire. Obtenir et vérifier cette empreinte par un canal de confiance distinct. |
| `Crl__CheckpointPath` | Chemin absolu obligatoire du checkpoint anti-retour durable ; dossier protégé et accessible en écriture au service. |
| `Crl__ServiceName` | Nom SCM ; défaut `KermariaVpnCrlCandidate`, identique au nom déclaré par l'installeur. |
| `Crl__Route` | Chemin HTTP de publication ; défaut : `/crl`. |
| `Crl__RenewWarningHours` | Seuil d'alerte en heures, de 1 à 8760 ; défaut : 24. |
| `Crl__PollSeconds` | Intervalle du moniteur en secondes, de 5 à 3600 ; défaut : 300. |
| `Crl__RenewEnabled` | Active le renouvellement local ; défaut : false. |
| `Crl__RenewExecutable` | Chemin absolu de l'outil PKI, si le renouvellement est activé. |
| `Crl__RenewStatePath` | Chemin absolu du registre de la CA locale, si le renouvellement est activé. |
| `ASPNETCORE_URLS` | Adresses d'écoute HTTP explicites, par exemple `http://127.0.0.1:5089`. |

Ces valeurs doivent être accessibles au compte du service. Protéger par ACL Windows le certificat épinglé, la configuration et surtout le répertoire de la CRL : lecture pour le compte de service, écriture uniquement pour le processus de publication autorisé. Configurer l'écoute et les règles réseau selon le contexte ; le service ne modifie pas le pare-feu. Les CRL sont publiques, mais leur disponibilité et l'intégrité de leur publication sont essentielles. HTTP ne fournit pas de confidentialité ni de protection de transport ; leur signature doit être vérifiée par chaque client.

```powershell
# Exemple de configuration uniquement ; remplacer tous les chemins et l'empreinte.
$env:Crl__Path = 'C:\chemin\autorise\issuer.crl'
$env:Crl__IssuerCertificatePath = 'C:\chemin\autorise\issuer.cer'
$env:Crl__IssuerSha256 = '<64-caracteres-hexadecimaux-verifies>'
$env:Crl__CheckpointPath = 'C:\chemin\autorise\publication-checkpoint.json'
$env:Crl__RenewWarningHours = '24'
$env:ASPNETCORE_URLS = 'http://127.0.0.1:5089'
dotnet run --project .\CrlService.csproj
```

Pour un binaire Windows autonome sans runtime .NET préinstallé, après installation du SDK et restauration des dépendances : `dotnet publish .\CrlService.csproj -c Release -r win-x64 --self-contained true`. L'installation SCM, son compte, sa configuration et ses ACL doivent être préparés et validés séparément ; aucun script d'installation ne modifie la machine.

## Renouvellement et limites

Un émetteur autorisé doit produire une nouvelle CRL complète avant `nextUpdate` et remplacer le fichier dans le même volume. Le service relit le fichier à chaque appel et vérifie immédiatement la nouvelle version. Par défaut, le seuil déclenche une alerte, y compris sans trafic HTTP. Si le renouvellement est explicitement activé et configuré, le moniteur lance la commande locale `renew` ; les accès, ACL et le fonctionnement SCM restent à qualifier. Avec une CA hors ligne, laisser l'option désactivée et utiliser une procédure externe autorisée. Après expiration ou retrait, la réponse devient `503`. Les changements d'horloge affectent ces vérifications.

Le service conserve un checkpoint de numéro et d'empreinte et refuse les retours arrière. Sa suppression ou sa restauration, et la première CRL acceptée sans référence préalable, restent des limites à traiter par ACL et exploitation. Les clients peuvent conserver en cache une CRL antérieure malgré `no-store` ; le service ne peut pas invalider leurs caches. Ce code ne prouve ni disponibilité d'une CA, ni renouvellement réel, ni fonctionnement sous SCM ou sur un réseau de production.

## Vérifications locales

```powershell
dotnet build .\CrlService.csproj
dotnet run --project .\tests\Tests.csproj
```

Les tests créent uniquement un certificat et une CRL éphémères de fixture dans le dossier de sortie des tests. Ils vérifient les refus liés à l'expiration, aux dates futures, à l'empreinte, à la signature, à la troncature et à l'absence du fichier. Ils ne sollicitent aucune CA opérationnelle ni VM.

