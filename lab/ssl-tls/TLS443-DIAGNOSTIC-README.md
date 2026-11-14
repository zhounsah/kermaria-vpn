# Diagnostic TLS 443 — LAB_ONLY

Ce sidecar ne contient ni moteur, ni politique, ni grants, ni carte réseau VPN. Il écoute uniquement `198.18.10.1:443`, accepte seulement l'IP source `198.18.10.2` et s'arrête après 1 à 300 secondes. Un refus KVP3 est attendu. **Ne pas interpréter un handshake ou un EOF comme Connected.**

Les fichiers `serveur.cer`, `client.cer`, `ca.cer` sont uniquement les DER publics existants, extraits des identités 90 jours et de la CA ; aucune clé ne doit être exportée. Leurs SHA-256 attendus sont respectivement `2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66`, `9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED` et `FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319`. Le programme contrôle les empreintes avant ouverture. Copier uniquement le certificat public client sur le contrôleur.

Sur le contrôleur, après vérification de la cible, de l'absence d'écoute conflictuelle sur `198.18.10.1:443` et de la validité du flux CRL existant, lancer sous LocalSystem avec les quatre chemins locaux explicites :

```powershell
.\kvp-tls443-diagnostic.exe .\serveur.cer .\client.cer .\ca.cer 'C:\LAB_ONLY\kvp-mtls-20261111\incoming\current-base.crl' 300
```

La clé serveur est acquise exclusivement via CNG dans `LocalMachine\My`. Avant écoute, WebPKI vérifie le client connu avec la CA épinglée et la CRL de base, puis `windows_chain::verify` vérifie sa chaîne et sa révocation via CryptoAPI Windows. Le chemin CRL ci-dessus est celui du flux existant ; vérifier qu'il est présent, à jour et adapté à l'émetteur. Si un contrôle échoue, aucun listener ne démarre. Ne pas substituer une CRL de test.

Sur le client, exécuter la sonde sous LocalSystem, dans la durée du listener :

```powershell
.\Tls443Probe.exe positive
.\Tls443Probe.exe old-pin <ANCIEN_SHA256_SERVEUR_RELEVE_SUR_LA_CONFIGURATION>
.\Tls443Probe.exe bad-alpn
.\Tls443Probe.exe tls12
.\Tls443Probe.exe no-client
```

Le mode `old-pin` exige l'ancienne empreinte exacte observée localement, distincte de la nouvelle. Les modes négatifs retournent le code 1 ; le code seul ne prouve pas un refus cryptographique. Conserver les événements JSON et les journaux des deux côtés, puis corréler étape, callback, empreintes, protocole, ALPN et motif serveur. Une erreur TCP, un délai ou une erreur locale de certificat ne prouvent pas le refus testé. TLS 1.3 peut différer la réception d'une alerte liée au certificat client jusqu'à la première lecture ; le mode `no-client` effectue cette lecture si le handshake côté client revient.

## Sonde mTLS de gestion sur 5089

La version 5089 de la sonde comprend aussi les modes suivants, à lancer sous LocalSystem depuis `198.18.10.2` après la bascule du service de gestion sur `198.18.10.1:5089` :

```powershell
.\Tls443Probe.exe management
.\Tls443Probe.exe management-old-client <SHA256_DER_CLIENT_HISTORIQUE>
.\Tls443Probe.exe management-no-client
.\Tls443Probe.exe management-wrong-server-pin <SHA256_SERVEUR_DIFFERENT_DU_NOUVEAU>
```

TLS 1.3, nom `KVP-MCTRL-LAB.lab.home.bzh`, chaîne Windows et révocation en ligne restent obligatoires. La sonde choisit chaque certificat client par son SHA-256 dans `LocalMachine\My`, avec clé utilisable par SYSTEM ; elle ne l'exporte pas. Si l'ancien certificat échoue à la vérification locale de chaîne/révocation, le résultat est un refus local, pas une preuve de HTTP 403. Le mauvais pin serveur doit échouer dans le callback TLS et ne doit pas envoyer de requête.

La requête utilise ALPN `http/1.1` et `GET /machine/v1/managed-adapters/channel`, sans en-tête d'authentification ni upgrade WebSocket. Si l'identité neuve est admise par le service, la réponse attendue est `400` ; avec ancienne identité refusée à l'enrôlement, `403`. Le code HTTP effectivement reçu et sa correspondance à cette attente sont journalisés ; les autres résultats, dont absence de certificat et erreurs TLS, doivent être corrélés au journal serveur. `400` ne prouve pas un canal WSS : la preuve fonctionnelle WSS dépend du service agent réel.

Pour le positif, chercher `tls_observed` avec chaîne/CA/pin vrais, certificat client attendu, TLS 1.3 et `kermaria/3`, puis la fermeture après KVP3 et `request_refused`/`Unauthorized` côté serveur. La fermeture sans cet événement reste une preuve incomplète. Une fermeture TLS abrupte peut aussi apparaître comme une IOException ; la corrélation avec le journal serveur est indispensable. Aucun code ne publie de session VPN.

**Limite CRL :** `rustls-webpki` ne prend pas en charge les CRL delta. Le listener applique la CRL de base à chaque handshake ; le contrôle préalable CryptoAPI porte sur le seul certificat client attendu et utilise la chaîne et les CRL gérées par Windows. `Endpoint.accept` ne réalise pas ce contrôle Windows à chaque handshake ; le précontrôle ne restreint pas non plus le handshake à cette seule empreinte cliente. Tout autre certificat client valide pour la CA reste soumis à la CRL de base et ne reçoit aucun grant. Ne pas qualifier la révocation delta par connexion ni en temps réel. Si le flux delta ou la chaîne Windows ne peut être vérifié, reporter l'essai.

Le binaire serveur dépend de Windows, CNG, CryptoAPI et des bibliothèques système UCRT. La sonde Windows x64 est publiée avec son runtime .NET ; les archives sont prévues pour un transfert par l'opérateur et ne contiennent aucun certificat ni clé.
