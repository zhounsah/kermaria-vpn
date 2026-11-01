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

La fenêtre affiche une **interface UI-MOCK complète**, distincte du client VPN normal, avec huit rubriques issues des maquettes : **Accueil, Connexions VPN, Hubs virtuels, Réseau et adaptateurs, Règles d'accès, Journaux, Paramètres et Administration**.

Le tableau de bord présente une connexion, des profils, des adaptateurs, des statistiques et un graphique **entièrement fictifs**. Les boutons de connexion/déconnexion, d'ajout de profil, de hub et de règle, ainsi que l'effacement des journaux, modifient uniquement les collections en mémoire de cette fenêtre. Aucun agent, pilote, service, socket ou réseau réel n'est contacté.

**Aucun profil n'est enregistré sur disque par cette nouvelle fenêtre.** Les données mock sont réinitialisées à chaque lancement. Fermer la fenêtre pour quitter.

### Lanceur recommande quand Kermaria.Client.exe est deja ouvert

Le script suivant compile le mock dans un dossier de sortie unique, sans fermer la fenetre existante :

```powershell
cd "C:\Users\zhounsah\Documents\Dev\Kermaria VPN"
.\scripts\ouvrir-ui-mock-windows.ps1
```

Il ne demarre aucun service VPN ni pilote NDIS. Fermer la fenetre mock pour quitter le lanceur.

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

La console Web comporte maintenant aussi des vues de démonstration pour **Serveurs/HA, Identités, Politiques/ACL et Paramètres**. Dans le mock, l'administrateur peut ajouter un utilisateur ou une règle fictive ; l'auditeur ne peut que consulter. Les choix de paramètres sont locaux à la page et n'ont aucun effet sur Windows ou sur les serveurs. Depuis l'adresse sans paramètre (?ui_mock absent), un lien **Ouvrir UI-MOCK** permet d'accéder directement à la démonstration.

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


Les sources sont dans `windows/client/Kermaria.Client/` et `server/web/src/mock.ts`. Les tests mock sont dans `server/web/tests/mock.test.mjs`.
