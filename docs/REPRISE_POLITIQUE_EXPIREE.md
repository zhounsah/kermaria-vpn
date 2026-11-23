# Reprise d’une politique signée après expiration

Le moteur commercial conserve un état d’administration seule lorsqu’il vérifie une publication signée expirée, liée à son organisation et à son point de contrôle. À froid ou après expiration en cours d’exécution, seule l’API d’état authentifiée sur la boucle locale est disponible dans ce mode. Le prévol `--check-config` utilisé pour appliquer une politique exige toujours une révision valide.

La commande de console **Reprendre après expiration** exige une nouvelle approbation et la même autorité. La publication de reprise conserve le profil, les droits, les règles, le routage et les révocations. Elle change uniquement la révision et les dates. Le moteur valide toute la chaîne signée, puis exige un point de contrôle correspondant exactement à la nouvelle révision. Les anciens binaires rejettent les publications de reprise signées au format de déclaration 2.

Dans la revue des droits d’un hub ou d’une révision de reprise, **Appliquer** peut signer, publier, enregistrer le nouveau point de contrôle sur ce serveur et lancer la transition moteur à partir d’une seule confirmation explicite. La console affiche **Appliqué par le moteur** après relecture de la révision et de son empreinte via le canal authentifié. La garde extérieure reste disponible via le parcours avec références de confiance indépendantes.

La transition d’une politique peut rattacher le provisionnement aux binaires du MSI installé si le signataire épinglé et les chemins correspondent. Elle vérifie le manifeste et les binaires signés avant la revue et avant l’application. Le courtier existant conserve son identité et sa configuration réseau. Les fichiers de provisionnement sont sauvegardés avant l’écriture. Les journaux anti-rejeu sont préservés, y compris lorsqu’une tentative de démarrage exige une revue manuelle.

## Périmètre vérifié

Les suites Rust de l’autorité et du moteur, le test HTTP en boucle locale, les contrôles C# et les tests web sur fixtures couvrent la reprise et le refus des modifications de droits pendant celle-ci. La recette du MSI sur Windows Server avec une autorité de laboratoire et le cycle complet d’application restent à réaliser. La présente modification du produit n’a pas été déployée sur SRV-25.
