# Vérification CRL fraîche partagée

Référence projet : `server/pki/Kermaria.Crl/Kermaria.Crl.csproj` (`net10.0`). Espace de noms `Kermaria.Crl` ; API publique :

```csharp
Task FreshCrlVerifier.VerifyLeafAsync(
    X509Certificate2 leaf,
    byte[] issuerDer,
    string pin,
    string url,
    string statePath,
    TimeSpan timeout,
    CancellationToken cancellationToken = default);
```

L'appel retourne normalement uniquement si toutes les vérifications passent. Il lève une exception en cas d'échec ; **le consommateur doit attendre le résultat et refuser l'admission sur toute exception**, y compris annulation, expiration, erreurs réseau, parsing, certificat, accès au fichier et verrouillage. Le délai vaut pour la requête et la lecture du corps ; il doit être strictement positif et au maximum de cinq minutes. L'appelant reste responsable de ses propres contrôles de nom, SAN, EKU, autorisation et politique de session.

- `issuerDer` est le certificat public DER de l'émetteur direct ; `pin` est son SHA-256 hexadécimal à 64 caractères, obtenu par canal de confiance. La chaîne doit être directe et valide jusqu'à cette ancre épinglée. Les émetteurs intermédiaires ne sont pas pris en charge.
- `url` est une URL HTTP absolue. Elle doit être exactement égale, caractère par caractère, à l'unique URI de l'unique point de distribution CRL du certificat. Les autres formes de CDP sont refusées.
- Un nouveau téléchargement a lieu à chaque appel ; aucun repli sur une CRL locale ou sur le cache Windows n'est prévu. Le proxy et les redirections sont désactivés, les directives `no-cache`/`no-store` sont envoyées, et la réponse est bornée à 16 Mio. Ces directives ne prouvent pas qu'un intermédiaire HTTP ne renvoie pas une CRL antérieure encore valide.
- La CRL DER doit être complète, signée par l'émetteur épinglé, dans sa fenêtre de validité, dotée d'un numéro positif et ne pas révoquer `leaf`. Les extensions et algorithmes non pris en charge sont refusés. Le contrôle d'intégrité et de signature utilise les API .NET.
- `statePath` doit être un chemin absolu, durable et protégé contre modification, suppression et restauration non autorisées. Le processus doit pouvoir créer et modifier le fichier, son fichier `.lock` et les fichiers temporaires dans son répertoire. Le checkpoint associe émetteur, numéro et empreinte CRL et refuse le retour arrière ou une autre CRL de même numéro. La première CRL valide ne peut pas être comparée à une référence antérieure ; la perte/restauration de l'état compromet aussi cette garantie.
- Les accès concurrents utilisent un verrou de fichier exclusif ; un conflit peut lever `IOException`. Ne pas convertir cette erreur en succès. Isoler les checkpoints par émetteur et vérifier les ACL si plusieurs identités de service les partagent.

`bootstrap-accept` appelle cette même API. Le service de publication utilise le même validateur et le même format de checkpoint, mais son propre chemin d'état. Aucun consommateur existant n'est modifié par ce projet. Les fixtures hors réseau vérifient CDP exact, chaîne de fixture, signature CRL, révocation et anti-retour ; elles ne prouvent pas le téléchargement réseau ou un comportement natif SCM/TLS.
