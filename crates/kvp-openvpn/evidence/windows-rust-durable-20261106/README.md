# Preuves Windows DEV — contrôle Rust maintenu sous bail

Les relevés sont issus des deux VM privées identifiées dans
[le rapport local](../../WINDOWS_RUST_DURABLE_20261106.md), le 6 novembre 2026.
Ils n'attestent ni une autorité Kermaria produit, ni une connexion moteur/API.

| Fichier | Nature |
|---|---|
| `historical-log-diagnostics.json` | Lecture rétrospective des seuls logs historiques 07/08 : hash du fichier, indices de lignes et catégories ; aucun texte brut |
| `checks.json` | Commandes locales réellement exécutées, résultats Windows, versions et SHA-256 des deux binaires |
| `native-positive-01.json` | Premier maintien réel au-delà de 45 s et stop ; diagnostics des trois preuves présents, ligne combinée éliminée par l'ancien filtre. Conservé intact |
| `native-expiry-01.json` | Même binaire, filtre corrigé, maintien puis expiration signée sans stop ; marqueur combiné et expiration explicite, retrait TUN et baselines |
| `native-positive-02.json` | Même binaire, filtre corrigé, maintien puis stop demandé et rejet du rejeu |
| `verification.json` | Résultat du vérificateur hors ligne sur les trois relevés |

Le binaire Rust vient de `385cff8dc6fb798fec0d0805fac946d67f313b22`.
La révision `0ce7e660f122d78e01ac41184413911f57d40bc4` corrige la collecte
PowerShell et documente le premier essai, sans changement des sources Rust.
Les deux binaires ont les mêmes empreintes dans chaque essai ; le transfert
vers chaque invité est contrôlé par SHA-256 avant lancement.

Les grants contiennent des identités LAB, certificats publics par empreinte,
nonces et signatures sous une ancre fixture. Ils ne contiennent aucune clé
privée ni mot de passe. L'ancre et les signatures attestent l'intégrité du
grant fixture, pas la provenance des snapshots Windows. `ProductConnected`
reste faux dans tous les relevés.

`Before`/`After` comparent les champs réellement collectés : adaptateurs,
adresses hors WellKnown, routes, interfaces IP, noms/état/action/direction des
règles pare-feu et services OpenVPN/Kermaria. Ce n'est pas une comparaison
de tout l'état du système ni de chaque filtre de toutes les règles ; les
filtres des règles du banc sont vérifiés séparément avant leur retrait.

Les timestamps de diagnostic sont des epochs à la seconde. Les temps de
processus/collecte sont ceux de Windows. Il n'y a pas de garantie temps réel.
L'ordre du tableau `Markers` concatène stdout puis stderr : utiliser les
epochs pour corréler, sans interpréter cet ordre comme une trace temporelle.

Relecture sans mutation :

```powershell
python crates/kvp-openvpn/evidence/windows-rust-durable-20261106/verify_evidence.py
```

Le vérificateur échoue si une assertion manque ; il ne lance ni VPN ni
commande distante. Les journaux backend bruts et les clés restent exclus.
