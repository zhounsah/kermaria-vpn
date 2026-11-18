# Fixture indépendante prévue — qualification native sur SRV-25

Cette fixture est réservée aux tests demandés et n'est ni un profil par défaut ni une configuration commerciale distribuée. Les objets éventuels porteront le préfixe lisible `Qualification Kermaria 20261117`, dans une organisation distincte de l'organisation existante. Aucun droit ne doit être ajouté au hub existant MGMT. Les identifiants techniques seront ceux générés par les formulaires.

Le certificat serveur et le certificat client seront sélectionnés parmi les certificats machine existants et valides ; seules leurs parties publiques seront sélectionnées ou exportées. Aucune clé privée ne sera exportée. TLS sera testé sur un port choisi explicitement pour la fixture, après contrôle d'occupation ; 443 reste un conflit observé avec SstpSvc, sans repli automatique ni arrêt du service tiers.

L'autorité de signature de politique, les droits et le profil de la fixture ne seront créés qu'au moyen des confirmations administrateur du produit. L'autorité/champs de confiance seront propres à la fixture et ne remplaceront pas ceux d'une configuration existante. Démarrage et interruption éventuelle du moteur nécessitent les étapes explicites du produit. Aucune activation implicite de hub, route, ACL, DNS ou utilisateur de production.

La preuve devra distinguer : configuration enregistrée, publication signée, préparation, installation du moteur, initialisation réelle, authentification KVP, puis trafic. Les fichiers et journaux de la fixture seront conservés pour contrôle ; aucune suppression globale ni retour arrière des journaux anti-rejeu ne sera utilisé pour masquer un résultat.

État à la rédaction : plan uniquement. Aucun de ces objets métier de fixture n'a encore été créé.
