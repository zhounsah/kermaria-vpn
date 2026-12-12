# OpenVPN Windows · témoin de phase et arrivée du TAP

Le Host et l’Agent attendent l’adresse TAP signée avant la première preuve. Seule l’absence temporaire ou l’état Windows de préparation de cette même adresse peut rester en attente, sous le délai existant. Une adresse concurrente et la perte d’une adresse déjà observée entraînent le refus. L’attente ne permet ni confirmation de données ni état Connected.

La source `Kermaria-NativeGateway-Host` publie l’événement 5 `OpenVpnPeerObserved` au niveau Verbose. Les champs sont le bail, le GUID et le LUID d’interface, le PID, son FILETIME de création, le CID et le KID Community et les compteurs d’octets. Ils viennent d’une même relecture du worker authentifié après l’acquittement Community et la vérification du TAP. L’événement 6 `OpenVpnAdmissionObserved` distingue `bootstrap`, `active` et `closed` après leurs contrôles effectifs. Un permis de données est vérifié avant d’émettre `active`.

La suite Host candidate passe 170 assertions et les contrôles d’ordre de phase, avec un lecteur EventSource sur fixtures. Le cas du certificat divergent ne produit aucune phase positive. Le test ne lance pas Community sous Windows et ne pose pas de filtre WFP. Sur le banc, relier les deux événements aux structures natives et aux échanges réellement reçus, et conserver les traces brutes en privé.
