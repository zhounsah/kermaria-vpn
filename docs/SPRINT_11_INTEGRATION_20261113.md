# Sprint 11.1/11.2 — intégration réelle, 13 novembre 2026

`LAB_ONLY`. Branche d'intégration `claude/v11-integration-20261113`, aucune
fusion vers `main`. Laboratoire NDIS080 **non touché** : il reste à Codex pour
ses pilotes et ses mesures.

Ce rapport distingue trois états : ce qui fonctionne réellement, ce qui ne
fonctionne qu'avec des composants simulés, et ce qui reste bloqué.

---

## 1. Ce qui fonctionne réellement, vérifié aujourd'hui

### La compilation Rust, rétablie sur ce poste

Les rapports de sprint signalaient depuis le 5 novembre que les tests Rust
n'avaient jamais tourné jusqu'au bout ici, `dlltool.exe` étant absent. La
cause est précise : la cible par défaut est `x86_64-pc-windows-gnu`, qui lie
par `gcc`, et aucune chaîne MinGW n'était sur le `PATH`. MSVC n'est pas une
option sur ce poste : ni Visual Studio ni le SDK Windows n'y sont installés.

MinGW-w64 a donc été installé en portée utilisateur
(`winget install --id BrechtSanders.WinLibs.POSIX.UCRT --scope user`, retrait
par `winget uninstall`), et `scripts/env-rust-lab.sh` fixe l'environnement en
gardant les artefacts sous le dossier du projet.

Résultat : `kvp-policy`, `kvp-router`, `kvp-server` et `kvp-transport-quic`
compilent, et leurs suites passent entièrement — 18 tests pour le moteur, 16
pour le transport QUIC, et les autres modules. Ce n'était pas vérifiable
auparavant.

### Le parcours Web → moteur → politique signée → session QUIC

`lab/test-sprint11-real-control.py` existait mais n'avait jamais pu tourner
ici. Deux obstacles, tous deux corrigés :

- la racine des fixtures visait `%LOCALAPPDATA%\KermariaVPN`, espace de travail
  proscrit par les consignes du projet. Elle suit maintenant
  `KVPN_LAB_SECRETS_ROOT`, la racine durable à ACL restreintes, et le banc
  transmet la variable au générateur, qui vérifie que le dossier de campagne
  en est bien un enfant direct. La clé de signature Ed25519 ne descend jamais
  dans l'arbre Git ;
- le port QUIC était réservé en liant une socket **TCP**. Windows réserve des
  plages par protocole, notamment pour Hyper-V : un port libre en TCP peut
  être interdit en UDP, et le moteur échouait au bind avec l'erreur 10013. Le
  port est désormais réservé sur le protocole réellement utilisé.

Les deux variantes passent, sans aucun composant simulé :

| Variante | Résultat |
| --- | --- |
| Ajout d'un port sur un hub existant | `PASS`, révision 2, ports [1, 2] |
| Premier port isolé d'un hub administratif | `PASS`, révision 2, port [1] |

Chaîne exercée : API .NET réelle → moteur Rust réel → signature Ed25519 par un
composant séparé → redémarrage et application effective de la révision →
confirmation `applied` par l'API → session QUIC mTLS observée, avec attribution
au certificat client authentifié → fermeture propre et effacement de
l'attribution. Refus vérifiés au passage : auditeur en écriture 403,
cross-organisation 403, rejeu identique 200, rejeu modifié 409, mutation sans
CSRF 403.

Preuves : `lab/evidence/sprint11-integration-20261113/`.

### La console Web pilotant le moteur réel, du navigateur

`lab/sprint11-integration/demo-integration-lab.py` monte en une commande une
PKI jetable, le moteur et l'API servant la console compilée, puis rend la main.
Les jetons ne sont jamais écrits sur la sortie standard : ils sont déposés dans
`acces-console.json`, sous la racine privée.

Parcours réellement effectué dans le navigateur :

1. ouverture de la console, qui affiche d'abord « Moteur indisponible » — la
   console ne prétend rien avant d'avoir vérifié ;
2. ouverture d'une session d'administration de 15 minutes par jeton ;
3. instantané du moteur réel : organisation `lab-org`, hub `lab`, ports 1 et 2,
   compteurs de trames, journal d'audit ;
4. ouverture d'une session QUIC mTLS réelle par `kvp-probe-lab` ;
5. la console voit la session apparaître : hub `lab`, port 2, `Connecté`,
   transport `quic_udp`, listener `quic-0` ;
6. **déconnexion administrative depuis la console**, avec saisie d'une raison :
   la session QUIC est réellement fermée, le port repasse à `Déconnecté` et la
   ligne de session disparaît. Audit : `engine.session.disconnect` sur `lab/2`,
   `intent` puis `200`.

C'est le parcours administrateur de bout en bout, sur moteur réel. Il ne passe
pas par WPF.

### La console Web, deux défauts réels corrigés

Le plus gros fichier de tests de la console, `tests/api.test.mjs`, **ne se
chargeait pas** : `api.ts` importait `./listenerApi` sans extension, ce que
Vite tolère mais que Node refuse. 23 tests ne tournaient donc pas, sans que
rien ne le signale clairement. Une fois l'extension ajoutée, `listenerApi.ts`
restait intestable sous Node, qui ne retire que les annotations de type et
refuse les propriétés de paramètre de constructeur ; les champs sont désormais
explicites.

La suite passe maintenant de 26 à **49 tests, 0 échec**, et la compilation
TypeScript reste propre.

### Les suites .NET du client

La suite complète de `Kermaria.Client.Tests` passe : pompe bidirectionnelle,
codec de trames QUIC, admission KVP2/KVP3, cycle de vie du transport,
quarantaine sur fermeture ambiguë, baux KVA1/KVR0/KVR1/KVX1, IOCTL KVI1/KVI2,
superviseur de service. Toutes ces vérifications s'appuient sur des doubles :
**sans SCM, sans pilote, sans poignée de main réelle**.

---

## 2. Ce qui ne fonctionne qu'avec des composants simulés

- **Les suites client .NET** ci-dessus : comportement du code prouvé, pas effet
  système. Leur libellé le dit déjà, et il ne faut pas le lire autrement.
- **La section « Hubs simulés » de la console** est explicitement étiquetée
  « Données simulées », avec la mention que ces hubs n'existent que dans le
  back-end de laboratoire. Aucune donnée simulée n'est donc présentée comme
  opérationnelle ; les sections « Hubs observés » et « Sessions observées »
  viennent, elles, de l'instantané moteur.
- **Les modes `KVPN_UI_MOCK=LAB_ONLY` et `?ui_mock=LAB_ONLY`** restent des
  démonstrations d'interface sans moteur et ne doivent jamais servir de preuve.
  Le banc de ce lot ne les utilise pas.
- **Les mesures de session** — adresse, durée, octets, latence, méthode
  d'authentification — sont affichées « Non disponible » par WPF, parce que
  l'IPC ne les transporte pas. C'est honnête, mais incomplet au regard de la
  priorité 4 : voir le point ouvert ci-dessous.

---

## 3. Ce qui reste bloqué, et par quoi

### Le parcours WPF → service → session, sur ce poste

Le code existe et n'est pas un prototype creux : `MainViewModel` appelle
réellement `list`, `status`, `connect` et `disconnect` sur la conduite
`KermariaVpnLabPilotV1`, ne tient jamais la réponse d'une commande pour un
état, et `PilotControllerLab` ouvre une véritable session par
`LabServiceSession`. Ce qui manque n'est pas du code mais un **contexte
d'exécution**.

`PilotControlClient.VerifySystemServer` exige que le serveur de la conduite
soit un vrai service Windows : type `SERVICE_WIN32_OWN_PROCESS`, état
`Running`, compte `LocalSystem`, et PID exactement celui qui sert la conduite.
C'est une bonne protection, et il ne faut pas l'affaiblir pour faire marcher la
démonstration. Mais elle implique d'installer un service, donc une console
élevée — dont cette session ne dispose pas — et de préférence une machine
jetable plutôt que le poste de développement.

**Non fait, délibérément.** Installer un service Windows sur RDC-07 n'était pas
dans le périmètre accordé, et les VM NDIS080 appartiennent à Codex pendant ses
essais. Ce point attend une fenêtre et une VM jetable.

### Les mesures de session absentes de l'IPC

Pour que WPF affiche adresse, routes et durée, il faut que le service les
publie dans sa réponse `status`, et uniquement d'après ce qu'il a réellement
observé. Cela demande une extension du contrat IPC v1 des deux côtés, puis sa
qualification sous SCM — donc après le point précédent, sous peine de livrer un
affichage non vérifié. **Non entrepris dans ce lot** plutôt qu'entrepris à
moitié.

### Speed8 ne convient pas à ce parcours

La consigne suggérait de s'appuyer sur Speed8. Vérification faite, ce
laboratoire héberge strongSwan, xl2tpd et WireGuard sur Ubuntu, pour comparer
des protocoles tiers : il ne fait pas tourner `kvp-server-lab`, et ses
certificats ont expiré le 11 novembre 2026. Il n'apporte donc rien au parcours
Web → enrôlement → WPF. Le banc de boucle locale décrit plus haut le remplace
sans mobiliser l'hôte Hyper-V, ce qui respecte aussi la consigne de ne pas
concurrencer les mesures de Codex.

### Trafic réel

Le livrable attendu mentionnait du trafic réel. Le banc de boucle locale
transporte une session QUIC mTLS authentifiée, pas des trames Ethernet sur un
miniport : le plan de données natif exige le pilote NDIS, donc les VM de Codex.
**Non prouvé ici**, et aucun chiffre de débit n'est avancé.

---

## 4. Parcours reproductible

```bash
# 1. Environnement de compilation Rust
source scripts/env-rust-lab.sh
cargo build --release -p kvp-server --bins

# 2. API de contrôle et console Web
dotnet build -c Release server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj
cd server/web && npm ci && npm run build && npm test && cd ../..

# 3. Parcours automatique, deux variantes
python lab/test-sprint11-real-control.py
python lab/test-sprint11-real-control.py --first-port

# 4. Banc de demonstration interactif, console sur la boucle locale
python lab/sprint11-integration/demo-integration-lab.py
```

Le banc imprime l'URL de la console et le chemin du fichier d'accès ; il
nettoie sa campagne et ses clés à l'arrêt, sauf `--conserver`.

Prérequis Python : un interpréteur avec `cryptography`. Sur ce poste,
`.venv-lab` (hors Git) le fournit.

---

## 5. Verdict

| Critère du sprint | État |
| --- | --- |
| Web raccordé au moteur réel | **Réel**, vérifié au navigateur et en banc |
| Enrôlement machine depuis l'administration | **Réel** jusqu'à `applied` confirmé par le moteur |
| Application dans l'agent Windows | **Bloqué** : service sous SCM requis |
| Connexion/déconnexion depuis WPF | **Bloqué** : même cause |
| Sessions et états affichés | **Réel** côté console ; **incomplet** côté WPF |
| Reconnexion automatique qualifiée | **Doubles seulement** |
| Parcours d'installation reproductible | **Réel**, section 4 |
| Trafic L2/L3 réel | **Non prouvé** ici ; demande les VM de Codex |

Le Sprint 11.1 reste **NO-GO** sur son critère de démonstration, qui exige
Web → WPF → session moteur observée sur deux clients et un ping miniport
bidirectionnel. La moitié serveur de ce critère est désormais acquise et
reproductible ; la moitié client attend une VM jetable et une fenêtre.
