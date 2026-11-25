# Fixture intégrée console / politique / TLS

L’essai intégré a réussi le 25 novembre 2026. Ce banc réutilise une copie générée de `ssl_tls_fabric.rs` pour isoler le mode C# `--compile-managed-console-fixture`.

```powershell
./lab/console-policy-window/managed-fixture/Prepare-ManagedFixture.ps1 -CompilerDll <chemin-absolu-vers-Tests.dll>
```

Construire `server/control-api/Kermaria.Commercial.Tests/Tests.csproj` pour obtenir `Tests.dll`. La fixture Rust crée la politique initiale et un chemin de sortie neuf. Le mode C# démarre l’API protégée en boucle locale et utilise les routes d’enregistrement de la console pour l’ACL, l’identité certifiée et sa liaison VLAN. Il relit les données enregistrées et compile `managed-policy.json`. Le banc ajoute seulement un tableau `subject_bindings` vide à l’entrée C#. Les octets produits par le compilateur sont signés tels quels.

Les adresses et identités sont fictives. La liaison de certificat attribue le VLAN 55. L’ACL du hub autorise UDP de `192.0.2.10` à `192.0.2.20` vers le port 5300 et refuse le port 5301 en l’absence de règle correspondante.

Le moteur charge la révision 2 par sa source de politique signée. Le test compare l’empreinte observée aux octets émis par le compilateur, vérifie le certificat et le VLAN 55 dans l’admission TLS, puis observe UDP 5300 reçu, 5301 refusé et 5300 reçu à nouveau. Il vérifie également un refus pour une mauvaise audience et une organisation étrangère. Le signataire Ed25519 et les pairs TLS sont des fixtures.

La campagne a produit la révision 2 et l’empreinte `a8ae652350f29adbdcacea48616eb783b55c9f10e211ef0a4099e4ab38039341`, avec un test réussi. Les certificats éphémères et les dates rendent l’empreinte différente à chaque campagne. Le banc détruit son répertoire de données temporaire à la fin du test.

Ne pas confondre cet essai avec la fenêtre interactive React, le signataire commercial, l'installation, SCM ou un trafic Windows natif : ces preuves restent à réaliser dans un environnement autorisé. Le dossier `.generated` et `.build-cache` sont des sorties régénérables locales.
