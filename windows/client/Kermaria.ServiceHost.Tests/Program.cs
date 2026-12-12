// Analyse de la banque de pilotes : les étiquettes de pnputil sont traduites,
// l'analyse ne doit dépendre que des valeurs. La sortie française ci-dessous est
// une capture réelle de la VM de recette, paquet de production installé.
static void Check(bool value, string message) { if (!value) throw new Exception(message); }

const string Francais = """
Utilitaire Plug-and-Play Microsoft

Nom publié :     oem1.inf
Nom d’origine :      kermariavpn.inf
Nom du fournisseur :      Kermaria
Nom de la classe :         Net
GUID de la classe :         {4d36e972-e325-11ce-bfc1-08002be10318}
Version du pilote :     11/11/2026 0.8.0.0
Nom du signataire :        Kermaria VPN NDIS LAB ONLY 20261101
Attributs :         Legacy
Version WHCP :       Inconnu

Nom publié :     oem0.inf
Nom d’origine :      prnms009.inf
Nom du fournisseur :      Microsoft
Nom de la classe :         Printer
GUID de la classe :         {4d36e979-e325-11ce-bfc1-08002be10318}
Version de la classe :      4.0
Version du pilote :     06/21/2006 10.0.26100.4484
Nom du signataire :        Microsoft Windows
Attributs :         Legacy
Version WHCP :       Inconnu
""";

const string Anglais = """
Microsoft PnP Utility

Published Name:     oem3.inf
Original Name:      KermariaVpn.inf
Provider Name:      Kermaria
Class Name:         Net
Driver Version:     11/11/2026 0.8.0.0
Signer Name:        Kermaria VPN NDIS LAB ONLY 20261101

Published Name:     oem4.inf
Original Name:      netvwifibus.inf
Provider Name:      Microsoft
Class Name:         Net
""";

var francais = DriverPackage.ParsePublished(Francais);
Check(francais.SequenceEqual(["oem1.inf"]), "sortie française : nom publié non reconnu");

var anglais = DriverPackage.ParsePublished(Anglais);
Check(anglais.SequenceEqual(["oem3.inf"]), "sortie anglaise : nom publié non reconnu");

// Le paquet peut être publié plusieurs fois ; chaque nom n'est rendu qu'une fois.
Check(DriverPackage.ParsePublished(Francais + "\n" + Francais).SequenceEqual(["oem1.inf"]),
    "nom publié dupliqué");

// Aucun paquet du produit : rien ne doit être rendu, et surtout pas un oemN.inf voisin.
Check(DriverPackage.ParsePublished("""
Nom publié :     oem0.inf
Nom d’origine :      prnms009.inf
""").Length == 0, "paquet étranger rendu");
Check(DriverPackage.ParsePublished("").Length == 0, "sortie vide non neutre");

// Un nom d'origine qui ressemble à un nom publié ne doit pas écraser le candidat :
// seul le motif exact oemN.inf vaut nom publié.
Check(DriverPackage.ParsePublished("""
Nom publié :     oem7.inf
Nom d’origine :      KermariaVpn.inf
""").SequenceEqual(["oem7.inf"]), "nom publié à deux chiffres ou casse mixte refusé");
Check(DriverPackage.ParsePublished("""
Nom publié :     OEM12.INF
Nom d’origine :      kermariavpn.INF
""").SequenceEqual(["OEM12.INF"]), "casse non ignorée");
Check(DriverPackage.ParsePublished("""
Nom publié :     oemsetup.inf
Nom d’origine :      KermariaVpn.inf
""").Length == 0, "oemsetup.inf accepté comme nom publié");

// Un nom d'origine d'un autre paquet ne doit jamais récupérer le candidat précédent.
Check(DriverPackage.ParsePublished("""
Nom publié :     oem1.inf
Nom d’origine :      autre.inf
Nom publié :     oem2.inf
Nom d’origine :      KermariaVpn.inf
""").SequenceEqual(["oem2.inf"]), "candidat rattaché au mauvais paquet");

// Le MSI peut être construit sans paquet pilote. Dans ce cas il n'installe rien
// et ne doit rien retirer : sans ce discriminant, la désinstallation du client
// supprimait de la banque un pilote Kermaria posé par un autre moyen, avec le
// périphérique qui en dépend. Mesuré sur VM jetable le 12 novembre 2026.
string essai = Path.Combine(Environment.GetEnvironmentVariable("KVP_TEST_ARTIFACTS") ?? throw new Exception("KVP_TEST_ARTIFACTS required"), "kvp-pilote-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(essai);
try
{
    Check(!DriverPackage.PackageShipped(essai), "paquet absent déclaré livré");
    File.WriteAllText(Path.Combine(essai, "KermariaVpn.inf"), ";");
    try { DriverPackage.PackageShipped(essai); throw new Exception("paquet incomplet accepté"); }
    catch (InvalidDataException) { }
    File.WriteAllText(Path.Combine(essai, "KermariaVpn.cat"), "");
    try { DriverPackage.PackageShipped(essai); throw new Exception("paquet sans binaire accepté"); }
    catch (InvalidDataException) { }
    File.WriteAllText(Path.Combine(essai, "KermariaVpn.sys"), "");
    Check(DriverPackage.PackageShipped(essai), "paquet complet déclaré absent");
}
finally { }

Console.WriteLine("OK : lecture de la banque de pilotes indépendante de la langue, "
    + "sur capture réelle française et sortie anglaise ; aucun pnputil exécuté. "
    + "Retrait conditionné à un paquet réellement livré.");

string hash = new string('A', 64);
string different = new string('B', 64);
string SystemHash(string _) => hash;
void Reject(Action action, string message) { try { action(); } catch (InvalidDataException) { return; } throw new Exception(message); }
Check(DriverPackage.SelectOwnership([], ["oem1.inf"], hash, SystemHash) == "oem1.inf", "nouveau pilote non attribué");
Check(DriverPackage.SelectOwnership(["oem1.inf"], ["oem1.inf"], hash, SystemHash) is null, "pilote préexistant revendiqué");
Check(DriverPackage.SelectOwnership(["oem1.inf"], ["oem1.inf", "oem2.inf"], hash, SystemHash) == "oem2.inf", "mauvaise attribution");
Reject(() => DriverPackage.SelectOwnership([], [], hash, SystemHash), "absence acceptée");
Reject(() => DriverPackage.SelectOwnership([], ["oem1.inf", "oem2.inf"], hash, SystemHash), "ajouts ambigus acceptés");
Reject(() => DriverPackage.SelectOwnership(["oem1.inf", "oem2.inf"], ["oem1.inf", "oem2.inf"], hash, SystemHash), "préexistants ambigus acceptés");
Reject(() => DriverPackage.SelectOwnership(["oem1.inf"], ["oem2.inf"], hash, SystemHash), "disparition acceptée");
Reject(() => DriverPackage.SelectOwnership([], ["oem1.inf"], hash, _ => different), "INF installé divergent accepté");
var owned = new DriverPackage.OwnershipReceipt(1, @"C:\fixture\driver", hash, "oem2.inf", ["oem1.inf"], ["oem1.inf", "oem2.inf"]);
string? Remove(DriverPackage.OwnershipReceipt? r, string dir, string digest, string[] names, Func<string,string> f) => DriverPackage.SelectRemoval(r, dir, digest, names, f);
Check(Remove(owned, owned.Directory, hash, ["oem1.inf", "oem2.inf"], SystemHash) == "oem2.inf", "retrait non ciblé");
Check(Remove(owned with { OwnedPublishedName = null, Before = ["oem1.inf"], After = ["oem1.inf"] }, owned.Directory, hash, ["oem1.inf"], SystemHash) is null, "préexistant retiré");
Reject(() => Remove(null, owned.Directory, hash, ["oem2.inf"], SystemHash), "reçu absent accepté");
Reject(() => Remove(owned, @"C:\other", hash, ["oem2.inf"], SystemHash), "répertoire divergent accepté");
Reject(() => Remove(owned, owned.Directory, different, ["oem2.inf"], SystemHash), "charge utile divergente acceptée");
Reject(() => Remove(owned, owned.Directory, hash, ["oem1.inf"], SystemHash), "nom absent accepté");
Reject(() => Remove(owned, owned.Directory, hash, ["oem2.inf", "OEM2.INF"], SystemHash), "nom ambigu accepté");
Reject(() => Remove(owned, owned.Directory, hash, ["oem2.inf"], _ => different), "INF système divergent accepté");
Console.WriteLine("OK : attribution et retrait fail-closed, fixtures uniquement.");

Reject(() => DriverPackage.SelectOwnership([], ["oem2.inf"], hash, SystemHash, ["OEM2.INF"]), "nom système préexistant revendiqué");

Reject(() => Remove(owned with { Before = ["oem2.inf"] }, owned.Directory, hash, ["oem2.inf"], SystemHash), "reçu revendiquant un préexistant accepté");

// Exercise the actual install preflight with a spy: the unsupported package
// must fail before the supplied continuation can perform any operation.
int continuations = 0;
Reject(() => DriverPackage.ExecuteInstallPreflight(true, () => continuations++), "installation non attribuable acceptée");
Check(continuations == 0, "continuation exécutée avant le refus");
DriverPackage.ExecuteInstallPreflight(false, () => continuations++);
Check(continuations == 1, "cas sans paquet non reconnu");
Console.WriteLine("OK : prévol d’installation sans opération PnP ni réservation pour un paquet non pris en charge.");
await ClientOperatorCliTests.Run();
