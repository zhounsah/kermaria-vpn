# Préparation du banc AD P3 sur SRV-01

Le propriétaire a validé deux forêts de fixture isolées. Le commutateur `KVP-P3-AD` (`be042c1c-d41b-4024-9254-966cb6986736`) a été créé en mode `Private`. Le média Windows Server 2025 Standard index 2 a été vérifié avec le SHA‑256 `52519F61D7FAD63B690F0437D5613A00069BD7E4DB239219C8A584E37EA678D7`. Les deux ressources ont un VHDX dynamique autonome sur `F:`, deux vCPU, une mémoire dynamique 2/2/4 Gio, Secure Boot et vTPM. Le prévol prévoyait 16 Gio au maximum avec le banc P5 encore actif, sous le plafond de 24 Gio. [Ressources et média](p3-host-media-and-switch.json) · [Plan P3/P7](PLAN-P3-P7.md)

| VM Hyper‑V et nom Windows prévu | GUID | VHDX |
| --- | --- | --- |
| `KVP-P3-DCA` | `29bbf96b-2033-4836-ad13-16df47d1edf9` | `F:\KermariaVPN\VM\P3-AD-20261210\KVP-P3-DCA\system.vhdx` |
| `KVP-P3-DCB` | `1061fe2b-6686-4d1a-855a-a155af629a00` | `F:\KermariaVPN\VM\P3-AD-20261210\KVP-P3-DCB\system.vhdx` |

Les VM démarrent sans raccordement réseau. Une référence d’amorçage distincte a été préparée par invité dans le coffre opérateur. La référence commune n’est pas introduite dans OOBE. Les deux VM ont avancé avec les paramètres régionaux français et l’option Windows de report de la clé de produit. Les deux consoles VMConnect exactes, titrées `KVP-P3-DCA sur KERMARIA-SRV-01.home.bzh` et `KVP-P3-DCB sur KERMARIA-SRV-01.home.bzh`, sont ouvertes sur **Paramètres de personnalisation**, avec l’initialisation du compte Administrateur intégré. Aucune saisie d’identifiant ou de secret n’a été faite dans la console. [Création DCA](p3-dca-provisioned.json) · [Création DCB](p3-dcb-provisioned.json)

À 12 h 52 min 27 s Paris, DCA et DCB sont les deux seules VM KVP en cours d’exécution, avec **4 Gio alloués**, 8 Gio maximum, battements disponibles et les deux cartes réseau déconnectées. Le commutateur `KVP-P3-AD` reste privé et les deux VM y sont encore non raccordées. L’opérateur doit saisir et confirmer sur chacun des deux écrans un mot de passe Administrateur propre à la fixture, sélectionner **Terminer** et signaler l’écran de connexion. Aucune valeur n’est à envoyer dans le chat. [Reçu du geste opérateur](p3-oobe-operator-handoff.json)

La validation de l’accès initial après la fin de l’OOBE et les checkpoints propres précèdent l’ajout des rôles AD. Les deux serveurs n’ont encore aucun rôle ni forêt de qualification installés. Le plan de recette prévoit ensuite les domaines de fixture et leurs zones DNS privées, sans passerelle ni accès à HOME.BZH. [Accès Windows LAB](../../../lab/common/ACCES-WINDOWS-LAB.md)
