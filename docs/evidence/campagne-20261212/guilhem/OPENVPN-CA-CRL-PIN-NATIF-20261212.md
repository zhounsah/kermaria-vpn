# OpenVPN · le pin conserve la CA et la CRL

Sur Community 2.7.0 épinglé, le client présente l’empreinte correcte du serveur dans le profil. Le serveur requiert le certificat client. Dans les deux sens la CA et la CRL sont fournies explicitement. Les matériaux et sockets restent dans des namespaces anonymes et un dossier tmpfs privé.

Deux refus natifs complètent les essais précédents. Avec le **bon pin serveur** et une autre CA, le client échoue en vérification TLS. Avec la bonne feuille client figurant dans la CRL serveur, Community rejette la révocation avant le contrôle du stage. Les deux scénarios vérifient l’absence de demande `CLIENT:CONNECT` dans le relevé borné. Les autres refus, la bonne adresse imposée, les échanges bidirectionnels et la confirmation TLS 1.3 mutuelle sur le TUN passent dans la même exécution. Le retour des baselines est observé.

La fixture `peer_certificate_native` réussit avec `community-runtime` en utilisant les sources Rust compilées sous Linux et le vrai exécutable Community. Aucun niveau de vérification ne change entre les tests, seules la CA client ou la CRL serveur sont substituées dans les cas de refus. Cela confirme le contrat TLS dans cette version Linux. La validation des certificats, des CRL et des refus du binaire Windows installé reste une étape du banc.
