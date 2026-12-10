# Bancs indépendants proposés pour P3 et P7

Le relevé SRV‑01 du 10 décembre et les images Windows déjà vérifiées servent de base au dimensionnement. Les noms ci-dessous désignent des invités à réserver ou à créer après attribution. Les VM historiques, le clone SSL, MSI-FRESH pendant P5 et l’éditeur de signature restent hors de ces deux bancs. La capacité mémoire permet chaque lot séparément. La disponibilité des moyens d’identité AD et de preuve d’exclusion HA doit encore être établie. [Relevé de campagne](RELEVE.md) · [Critères P3 et P7](../campagne-20261210/RECONCILIATION.md)

## P3 — Deux domaines AD strictement isolés

| VM dédiée proposée | Fonction | vCPU | RAM min./démarrage/max. |
| --- | --- | --- | --- |
| `KVP-P3-DCA` | Windows Server 2025, AD DS et DNS du domaine de ressources | 2 | 2/2/4 Gio |
| `KVP-P3-DCB` | Windows Server 2025, AD DS et DNS du domaine de comptes | 2 | 2/2/4 Gio |
| `KVP-P3-VPN` | Windows Server 2025, installateur serveur vérifié, membre du domaine de ressources | 2 | 2/2/4 Gio |
| `KVP-P3-CLIENT` | Windows 11 de recette distinct, membre du domaine de comptes | 2 | 2/2/4 Gio |

Réserver **16 Gio au maximum**. Une VM PKI TLS isolée et dédiée, si nécessaire, porterait l’enveloppe à **20 Gio** avec le même standard. Utiliser l’image Windows Server 2025 épinglée `52519F61…8D7` et l’image Windows 11 Pro 25H2 épinglée `2F11A0D7…78D3`, avec VHDX autonomes sur `F:`, UEFI Secure Boot et TPM. Le banc client actuel reste en attente de HVCI effectif et de la preuve LocalSystem du MSI. [Média Windows 11 et limites](CLIENT-WINDOWS11.md)

Proposer deux forêts de fixture sans relation avec HOME.BZH, sur un commutateur `Private` dédié. Les quatre invités reçoivent des IP statiques sans passerelle, DNS privé uniquement et résolution conditionnelle limitée aux deux zones du banc. Le domaine de ressources accepte les identités du domaine de comptes selon la relation approuvée, avec des comptes et groupes synthétiques. Le prévol doit prouver la résolution, l’orientation de l’approbation, l’accès effectif aux deux domaines pour le produit et l’absence de route vers tout autre réseau. Conserver les protections Windows, TLS, révocation, ACL et refus par défaut. Aucune racine, aucun compte ni GPO réels ne sont nécessaires.

L’annuaire de l’organisation du MSI 1.0.62 doit viser le FQDN LDAPS du contrôleur de la forêt B, avec suffixe UPN et `SearchBase` de B. Le produit utilise une portée d’annuaire par organisation et n’effectue pas de referral. Vérifier le bind Negotiate et la recherche LDAPS sous l’identité effective de la gestion, ainsi que l’identité et le SID du compte B. Le compte hors groupe de B et le même identifiant court dans A exercent deux refus distincts. Les groupes de la ressource A contenant un objet de sécurité étranger ne couvrent pas le résolveur de groupes du même domaine SID de ce paquet. La préparation LDAPS demande un certificat serveur et les éléments de confiance du seul LAB.

Prévoir un créneau exclusif de **préparation de 90 à 120 minutes**, puis **45 à 60 minutes** de recette après restitution de P5. Vérifier depuis la console l’admission d’un membre autorisé du second domaine, le refus d’un groupe exclu, le retrait d’un membre avec preuve de l’effet sur l’admission et la perte contrôlée du seul contrôleur B. Rétablir sa liaison privée et vérifier la reprise. Démarrer depuis des images propres documentées. Archiver les résultats et remettre le banc à l’arrêt. Si un retour de forêt est nécessaire, utiliser la restauration d’état système AD approuvée ou recréer les fixtures à partir des états antérieurs à la promotion, avec les deux domaines du banc fermés pendant l’opération.

## P7 — Deux services Windows autour d’une VIP et d’un témoin

| VM dédiée proposée | Fonction | vCPU | RAM min./démarrage/max. |
| --- | --- | --- | --- |
| `KVP-P7-NODE-A` | Windows Server 2025, premier nœud au paquet vérifié commun | 2 | 2/2/4 Gio |
| `KVP-P7-NODE-B` | Windows Server 2025, second nœud au même paquet et avec une identité distincte | 2 | 2/2/4 Gio |
| `KVP-P7-WITNESS` | Source indépendante d’exclusion et de preuve, sans trafic utilisateur | 2 | 2/2/4 Gio |
| `KVP-P7-CLIENT` | Client VPN et observateur de trafic et d’ARP indépendant des deux nœuds | 2 | 2/2/4 Gio |

Réserver **16 Gio au maximum**, ou **20 Gio** si un pair LAN distinct est nécessaire pour les deux sens du trafic. Prévoir des réseaux dédiés pour le contrôle mTLS et le trafic VIP. L’adresse VIP est statique et distincte des adresses de preuve. Les deux nœuds utilisent des identités TLS distinctes, des journaux protégés et une génération commune. Le tiers doit réellement garantir l’exclusion du précédent titulaire et l’empreinte durable, puis produire le reçu signé `fenced-until-reconciled` lié au défi et à l’époque exacte. Un témoin qui observe le trafic ou un état Hyper‑V aide à mesurer la recette. La promotion automatique positive demande le service d’exclusion habilité et une preuve qui reste valable jusqu’à réconciliation. [Contrat de preuve externe et de reprise](../../HA_AUTORITE_V1.md:224)

Sur **SRV‑01 seul**, réserver après P3 un créneau de **préparation de 90 à 120 minutes**, puis **60 à 90 minutes** de mesure. Ce banc permet la cession coopérative, la perte d’une VM, la partition entre invités, les refus d’acquisition et l’observation des deux MAC et du trafic VPN de la VIP depuis le client. Avec tous les rôles sur un seul hôte, la panne de SRV‑01 interrompt les deux nœuds, le témoin et le client. La recette de perte d’hôte exige un second hyperviseur de qualification attribué, un témoin dans un domaine de panne indépendant et une liaison de test inter-hôtes explicitement isolée et attribuée. Aucun hôte additionnel, service d’exclusion positif ni liaison inter-hôtes dédiée ne sont attestés actuellement. [Dernières preuves Windows et limites](../../HA_AUTORITE_V1.md:43) · [État P7](../campagne-20261210/RECONCILIATION.md:46)

Avant la restitution, relever l’unicité de la VIP, les permis, l’époque et la fin des flux. Réconcilier la configuration et les journaux par les mécanismes du produit avant de rouvrir l’ancien nœud. Conserver les preuves, arrêter les VM du lot et retirer les seules liaisons de fixture attribuées à l’essai. Préserver les points de retour propres avant enrôlement. Les checkpoints des deux nœuds en fonctionnement ne servent pas à ramener simultanément l’état de l’autorité à une époque antérieure.

Faire succéder P3 et P7. Les enveloppes maximales des configurations de base totalisent **32 Gio** et dépassent le plafond LAB de 24 Gio. Les travaux de préparation des dossiers et les contrôles d’artefacts peuvent avancer en parallèle hors invités.

## Séquence P7 proposée pour la perte d’une VM

La reprise du 10 décembre ne fournit ni deux installations Windows libres et attribuées, ni un service d’exclusion positif attesté. MSI-FRESH reste réservée à sa preuve WFP. Les consoles P3 attendent leur opérateur. Les 16 Gio prévus pour la configuration de base tiennent sous 24 Gio sur un créneau dédié. Les ressources et l’autorité de preuve doivent être attribuées avant lancement.

1. Épingler les deux installations de test, l’identité DHCP/DNS de fixture si elle est utilisée, les réseaux dédiés, le certificat mTLS de chaque nœud et ceux du service de preuve. Le témoin doit pouvoir vérifier l’embargo effectif et le maintenir indépendamment de la santé de la VM A. Son identité et ses clés de signature restent propres au banc. Décrire le mécanisme de clôture et de réouverture sous contrôle opérateur.
2. Partir de deux réplicas convergents, relever l’époque, le permis, l’historique et la VIP réellement détenue par A, puis établir depuis le client le trafic de fixture et sa référence temporelle.
3. Exercer l’arrêt contrôlé de la seule VM A. Vérifier depuis le client la perte du trajet et depuis B l’absence de promotion avant preuve. Le témoin vérifie la clôture attribuée à A et les données de référence. Une simple absence de battement ou l’état Hyper-V `Off` ne constitue pas un embargo maintenu.
4. Après le reçu signé `fenced-until-reconciled`, vérifier la promotion légitime de B, l’avancement attendu de l’époque, l’unicité de la VIP et la reprise du trafic observée depuis le client. Consigner séparément les refus sans témoin, avec reçu périmé ou identité divergente. Le test reste fermé en cas de preuve absente ou invalide.
5. Réconcilier A avec l’époque courante avant de permettre son retour. Vérifier qu’il ne reprend pas l’ancien permis. Préserver les preuves, arrêter les trois rôles et le client et restituer leurs seuls liens. Cette séquence couvre la perte d’une VM sur le même hôte. Elle laisse la perte d’un hyperviseur hors du verdict.

Le contrat produit sait consommer et vérifier le reçu. Les pièces actuellement disponibles couvrent des fixtures et le chemin coopératif. Elles ne fournissent pas un émetteur opérationnel qui constate et maintient l’exclusion. [Contrat de preuve externe](../../HA_AUTORITE_V1.md:224)
