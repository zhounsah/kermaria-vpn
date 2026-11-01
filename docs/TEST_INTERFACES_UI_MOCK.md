# Kermaria VPN ÔÇö tester les interfaces en mode UI-MOCK

> D├®monstration locale uniquement sur RDC-07. Aucun serveur Rust, service SCM, pilote NDIS, route, DNS ou VLAN nÔÇÖest utilis├®.

## Client Windows WPF

Dans un terminal PowerShell sur RDC-07 :

```powershell
cd "C:\Users\zhounsah\Documents\Dev\Kermaria VPN"
$env:KVPN_UI_MOCK = "LAB_ONLY"
try {
    dotnet run --project .\windows\client\Kermaria.Client\Kermaria.Client.csproj -c Release
} finally {
    Remove-Item Env:\KVPN_UI_MOCK -ErrorAction SilentlyContinue
}
```

La fen├¬tre affiche **UI-MOCK / donn├®es fictives**, un profil de d├®monstration et deux interfaces simul├®es. La fen├¬tre nÔÇÖouvre aucun pipe du service : le mode d├®mo se contente dÔÇÖun `AgentSnapshot` local.
Les quatre ├®crans WPF (Accueil, Profils, Adaptateurs, Administration) et la langue FR/EN sont testables ; aucun bouton ne connecte le VPN.
Les profils que tu modifies sont uniquement stock├®s dans `%LOCALAPPDATA%\Kermaria VPN\UI-MOCK\profiles.json`, distinct du vrai dossier `LAB_ONLY\profiles.json`. Fermer la fen├¬tre pour quitter.

## Console Web React

Dans **un second terminal PowerShell** sur RDC-07 :

```powershell
cd "C:\Users\zhounsah\Documents\Dev\Kermaria VPN\server\web"
npm run dev
```

Puis ouvrir dans Chrome :

`http://127.0.0.1:5173/?ui_mock=LAB_ONLY`

Le param├¿tre `ui_mock=LAB_ONLY` est **obligatoire**. Le mode mock du client TypeScript intercepte tous les appels m├®tier vers lÔÇÖAPI et renvoie des donn├®es fictives **sans aucun `fetch`**. Il nÔÇÖest pas n├®cessaire de d├®marrer lÔÇÖAPI ASP.NET ni le serveur Rust.

La page affiche `UI-MOCK ┬À DONN├ëES FICTIVES`. Deux boutons permettent de choisir un compte de d├®mo, puis cliquer sur **Ouvrir la session** :

- **Admin d├®mo** : visualiser les hubs/sessions/compteurs, cr├®er un hub simul├®, cr├®er ou supprimer un hub moteur vide, fermer une session simul├®e et afficher le journal.
- **Auditeur d├®mo** : consulter les m├¬mes ├®crans mais sans autorisation de cr├®ation, suppression ou d├®connexion.

Toutes les mutations nÔÇÖexistent que dans la m├®moire de cet onglet. **Recharger la page r├®initialise les donn├®es de d├®monstration.** Pour arr├¬ter Vite, revenir au terminal et presser `Ctrl+C`.

## V├®rifier les builds et tests

Depuis la racine du d├®p├┤t :

```powershell
dotnet build .\windows\client\Kermaria.Client\Kermaria.Client.csproj -c Release
cd .\server\web
npm test
npm run build
```

Contr├┤les valid├®s au moment de la cr├®ation du mock : WPF Release sans erreur, Web build r├®ussi, et **10/10 tests Web**, dont une r├®gression v├®rifiant quÔÇÖaucun `fetch` r├®seau ne part en mode mock.

## ├Ç ne pas confondre avec un vrai VPN

- `UI-MOCK` nÔÇÖinstalle aucun pilote et ne d├®marre pas `KermariaVpnLabAgent`.
- Les adresses `vpn-bureau.example` et `vpn-secours.example` sont des noms fictifs : **ne pas les utiliser dans un profil r├®el**.
- Le tableau de bord Web peut afficher des ports ┬½ connect├®s ┬╗, mais ils sont **enti├¿rement simul├®s**.
- Ne pas pr├®tendre valider ARP, ICMP, QUIC, HA ou lÔÇÖisolation des organisations avec cette d├®monstration.
- Ne pas utiliser de jeton de production dans les champs de d├®monstration.
- Sans `ui_mock=LAB_ONLY`, le frontend reprend son comportement r├®el et tente dÔÇÖacc├®der ├á lÔÇÖAPI locale `127.0.0.1:5088`. Il ne faut pas le confondre avec le mode mock.

Pour supprimer uniquement les profils WPF de test : `Remove-Item "$env:LOCALAPPDATA\Kermaria VPN\UI-MOCK\profiles.json"` (apr├¿s fermeture de lÔÇÖinterface).

Les sources sont dans `windows/client/Kermaria.Client/` et `server/web/src/mock.ts`. Les tests mock sont dans `server/web/tests/mock.test.mjs`.
