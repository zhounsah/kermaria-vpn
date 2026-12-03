# Restauration volatile du réseau du pair IPsec LAB

**Préparation uniquement — NOT RUN.** Cette procédure concerne uniquement le banc isolé sur `KERMARIA-SRV-01`. Elle n'a pas été exécutée sur une VM. Elle ne modifie aucun fichier réseau, ACL, credential, service, pare-feu, politique IPsec ou route persistante. L'exécution future nécessite une fenêtre d'intervention autorisée et un opérateur déjà habilité sur les deux invités concernés. Ne pas utiliser sur la Livebox ou en production.

Les sources du banc décrivent le pair Linux `KVP-IPSEC-S2S-LINUX`, GUID `decccc50-034d-4743-a326-43788b270638`, avec `Transport` sur `KVP-IPSEC-S2S-WAN` et `LAN` sur `KVP-IPSEC-S2S-LAN-B`. `New-IpsecLinuxVm.ps1` génère les deux MAC à la création et les enregistre dans `linux-created.json` ; aucune valeur n'est supposée ici. `Add-IpsecPrivateFixture.ps1` ajoute de façon volatile `10.245.30.2/24` sur `wan0`, `10.245.32.1/24` sur `lan0` et active `net.ipv4.ip_forward`. Le seed d'origine contient aussi des adresses `198.18.x` : ne pas les supprimer. Le client B utilise `10.245.32.2/24` et la passerelle `10.245.32.1`. Ces sources ne prouvent pas l'état présent.

## 1. Prévol Hyper-V en lecture seule

Exécuter sur l'hôte attendu, avec le module Hyper-V et les droits habituels, sans autre mutation. Le fichier `linux-created.json` est une preuve de création, pas un secret ; s'il manque ou ne correspond pas, arrêter avec `BLOCKED`.

```powershell
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'BLOCKED_HOST'}
$peerId=[guid]'decccc50-034d-4743-a326-43788b270638'
$winId=[guid]'85e509cf-fc64-42de-92bd-f7aa3da20516'
$aId=[guid]'47f3c7aa-8ea8-4e5c-a656-5230075727b4'
$bId=[guid]'b164f540-dab9-4a69-b7e1-76713a07c5f4'
$records=@(
    @{id=$peerId;name='KVP-IPSEC-S2S-LINUX'},
    @{id=$winId;name='KVP-IPSEC-S2S-WINDOWS'},
    @{id=$aId;name='KVP-IPSEC-S2S-CLIENT-A'},
    @{id=$bId;name='KVP-IPSEC-S2S-CLIENT-B'}
)
foreach($record in $records){
    $vm=Get-VM -Id $record.id -ErrorAction Stop
    if($vm.Name -cne $record.name -or $vm.State -ne 'Running'){throw 'BLOCKED_VM_IDENTITY_OR_STATE'}
}
$members=@{
    'KVP-IPSEC-S2S-WAN'=@($peerId,$winId)
    'KVP-IPSEC-S2S-LAN-A'=@($winId,$aId)
    'KVP-IPSEC-S2S-LAN-B'=@($peerId,$bId)
}
foreach($switchName in $members.Keys){
    $sw=Get-VMSwitch -Name $switchName -ErrorAction Stop
    if($sw.SwitchType -ne 'Private'){throw 'BLOCKED_SWITCH_NOT_PRIVATE'}
    $adapters=@(Get-VMNetworkAdapter -All | Where-Object {$_.SwitchId -eq $sw.Id})
    if($adapters.Count -ne 2){throw 'BLOCKED_SWITCH_MEMBERSHIP'}
    foreach($id in $members[$switchName]){
        if(@($adapters|Where-Object {$_.VMId -eq $id}).Count -ne 1){throw 'BLOCKED_SWITCH_MEMBERSHIP'}
    }
}
$proof='F:\KermariaVPN\VM\IPSEC-S2S-20261202\linux-created.json'
if(-not (Test-Path -LiteralPath $proof -PathType Leaf)){throw 'BLOCKED_CREATION_PROOF_MISSING'}
$created=Get-Content -LiteralPath $proof -Raw | ConvertFrom-Json
if($created.name -cne 'KVP-IPSEC-S2S-LINUX' -or [guid]$created.id -ne $peerId){throw 'BLOCKED_CREATION_PROOF_IDENTITY'}
$peer=Get-VM -Id $peerId -ErrorAction Stop
$current=@(Get-VMNetworkAdapter -VM $peer)
if($current.Count -ne 2){throw 'BLOCKED_PEER_NIC_COUNT'}
foreach($pair in @(@{name='Transport';switch='KVP-IPSEC-S2S-WAN'},@{name='LAN';switch='KVP-IPSEC-S2S-LAN-B'})){
    $now=@($current|Where-Object {$_.Name -ceq $pair.name -and $_.SwitchName -ceq $pair.switch})
    $then=@($created.nics|Where-Object {$_.Name -ceq $pair.name -and $_.SwitchName -ceq $pair.switch})
    if($now.Count -ne 1 -or $then.Count -ne 1 -or $now[0].MacAddress -notmatch '^[0-9A-Fa-f]{12}$' -or $now[0].MacAddress -ieq '000000000000' -or $now[0].MacAddress -ine $then[0].MacAddress){throw 'BLOCKED_PEER_NIC_OR_MAC'}
    [pscustomobject]@{role=$pair.name;switch=$pair.switch;mac=$now[0].MacAddress}
}
```

Conserver ces observations datées. Comparer les deux MAC et leur rôle avant de continuer. Ce prévol ne prouve pas l'identité de l'invité Linux.

## 2. Accès de contrôle et observation Linux

Utiliser uniquement le chemin de contrôle SSH déjà configuré et épinglé depuis l'invité Windows LAB, après authentification habituelle autorisée de cet invité. Le fichier existant `C:\KVP-IPSEC-S2S-LAB\lan-ssh-config` désigne historiquement `ipsec-peer` par `198.18.30.2`. Ne pas considérer cette adresse comme encore présente : vérifier la configuration effective avec `ssh.exe -G -F <config> ipsec-peer` et confirmer `HostName`, `UserKnownHostsFile`, `StrictHostKeyChecking` et `GlobalKnownHostsFile none` selon le contrôleur `Test-PinnedJumpConfig` de `Test-IpsecLanTraffic-CpuV2.ps1`. Le fichier épinglé attendu est `C:/KVP-IPSEC-S2S-LAB/lan-known-hosts`. Vérifier que le compte, la clé et la configuration existent déjà ; ne pas les afficher, créer ou modifier.

Si l'invité Windows, ce chemin, la clé d'hôte épinglée, l'adresse de contrôle ou `sudo -n` sont indisponibles, **BLOCKED**. Ne pas essayer une autre adresse, identité, console, modification Hyper-V ou canal de contournement. Un échec ou refus SSH est conservé tel quel.

Une fois le chemin validé et la session SSH existante authentifiée, relever côté pair, sans secret :

```sh
hostname
ip -br -4 addr
ip -o link show
ip -4 rule show
ip -4 route show table all
ip -6 route show default
cat /sys/class/net/wan0/address
cat /sys/class/net/lan0/address
cat /proc/sys/net/ipv4/ip_forward
sudo -n true
```

Arrêter `BLOCKED` si le hostname n'est pas `kvp-ipsec-peer`, si les MAC `wan0`/`lan0` ne correspondent pas aux rôles relevés à l'étape 1, si les interfaces ne sont pas actives, si une route par défaut IPv4 ou IPv6 est présente, si les interfaces ou tables de routage révèlent une portée extérieure au banc, ou si une adresse/prefixe cible est déjà attribué à une autre interface. Vérifier également l'absence de doublon ou de route conflictuelle pour les deux préfixes ; ne pas corriger une divergence en la supprimant. La preuve SSH épinglée et les MAC doivent être confirmées avant toute commande d'écriture.

## 3. Restauration et preuve

Avec les préconditions confirmées, enregistrer l'état initial et l'heure ; noter séparément quelles adresses étaient **absentes** et la valeur initiale exacte de `ip_forward` (`0` ou `1`). Ne pas utiliser `flush`, `replace`, netplan, cloud-init, édition de fichiers ou redémarrage de service. Si l'adresse correcte existe déjà exactement une fois sur la bonne interface, ne pas l'ajouter. N'exécuter chaque commande ci-dessous que pour l'adresse correspondante effectivement absente :

```sh
sudo -n ip -4 addr add 10.245.30.2/24 dev wan0
sudo -n ip -4 addr add 10.245.32.1/24 dev lan0
```

Le noyau crée les routes connectées correspondantes ; ne pas ajouter de route par défaut ou de route inter-LAN en clair. Si et seulement si la valeur initiale était `0`, que seules les interfaces et routes du banc ont été confirmées et que le transfert IPv4 est nécessaire à la recette, l'opérateur peut rétablir le réglage **volatile global** utilisé par la fixture initiale :

```sh
sudo -n sysctl -w net.ipv4.ip_forward=1
```

Ce réglage affecte le transfert IPv4 de l'invité entier jusqu'au redémarrage ; il n'est pas limité à un tunnel. Si sa portée ne peut pas être acceptée ou si un autre usage réseau existe, arrêter `BLOCKED`. Ne pas écrire de configuration persistante. Une erreur ou une déconnexion interrompt la procédure ; ne pas annoncer un succès partiel comme une restauration complète.

Relire hostname, MAC, adresses, `ip -4 rule show`, `ip -4 route show table all`, routes IPv6 par défaut et `ip_forward`. Les deux adresses doivent être présentes une seule fois sur les bonnes interfaces, les routes connectées correctes, les routes et règles étrangères inchangées et aucune route par défaut ajoutée. Confirmer par les procédures LAB existantes les routes côté Windows et client B, sans ping inter-LAN non protégé ni activation IPsec ici. Comparer avant/après et conserver uniquement les observations non sensibles. Verdict : `PASS` seulement après ces vérifications ; `PARTIAL` si une écriture a réussi mais que la relecture est incomplète ; `BLOCKED` avant écriture si un prérequis manque ; `FAIL` si une vérification confirme une divergence.

## 4. Retour arrière ciblé

Seulement si nécessaire et si le même accès et la même identité sont toujours confirmés, supprimer **uniquement** une adresse dont cette exécution a confirmé l'ajout et qui est encore présente exactement sur la même interface. Ne jamais retirer une adresse préexistante ou un état incertain :

```sh
sudo -n ip -4 addr del 10.245.32.1/24 dev lan0
sudo -n ip -4 addr del 10.245.30.2/24 dev wan0
```

Ne lancer que la ou les lignes correspondant aux ajouts prouvés. Si cette exécution seule a changé `ip_forward` de `0` à `1`, si sa valeur vaut encore `1` et qu'aucun autre acteur n'a pu la modifier depuis, la rétablir à `0` avec `sudo -n sysctl -w net.ipv4.ip_forward=0` ; sinon conserver l'état et signaler `PARTIAL`. Relire routes, adresses et valeur initiale. En cas d'incertitude sur la propriété ou l'accès, arrêter sans suppression et conserver les preuves.
