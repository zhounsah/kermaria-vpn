using System.Security.AccessControl;
using Kermaria.NativeVpn.Ras;

// Descripteurs en mémoire, puis une lecture seule de l'ACL existante de C:\.
internal static class AclTests
{
    private const string Installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string Service = "S-1-5-21-100-200-300-1001";
    private static readonly HashSet<string> Configured = new(StringComparer.Ordinal)
        { "S-1-5-18", "S-1-5-32-544", Installer };

    internal static (int Count, List<string> Failures) Run()
    {
        var failures = new List<string>();
        int count = 0;
        void Check(string name, Func<bool> test)
        {
            count++;
            try { if (!test()) failures.Add(name); }
            catch (Exception e) { failures.Add($"{name}: {e.GetType().Name}: {e.Message}"); }
        }
        bool Accept(string owner, string ace, bool file, ISet<string> trusted) =>
            RasProfileValidator.ProtectedDescriptor(new RawSecurityDescriptor($"O:{owner}D:P{ace}"), trusted, file);
        var fileTrusted = RasProfileValidator.FileTrustedSids(Configured, "S-1-5-18");

        Check("ancêtre propriétaire TrustedInstaller", () => Accept(Installer, "(A;;0x00000004;;;BU)", false, Configured));
        Check("ancêtre ajout de fichier par Users", () => Accept("SY", "(A;;0x00000002;;;BU)", false, Configured));
        Check("ancêtre ajouts fichier et répertoire par Users", () => Accept("SY", "(A;;0x00000006;;;BU)", false, Configured));
        Check("ancêtre ACE inherit-only ignorée", () => Accept("SY", "(A;IO;0x40000000;;;BU)", false, Configured));
        Check("ancêtre écriture TrustedInstaller autorisée", () => Accept("SY", $"(A;;0x40000000;;;{Installer})", false, new HashSet<string> { "S-1-5-18" }));
        foreach (uint right in new uint[] { 0x40, 0x10, 0x100, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000 })
        {
            uint currentRight = right;
            Check($"ancêtre droit dangereux {right:X8} refusé", () => !Accept("SY", $"(A;;0x{currentRight:X8};;;BU)", false, Configured));
        }
        Check("fichier création/écriture par Users refusée", () => !Accept("SY", "(A;;0x00000002;;;BU)", true, fileTrusted));
        Check("fichier propriétaire TrustedInstaller refusé malgré liste ancêtres", () => !Accept(Installer, "(A;;FA;;;SY)", true, fileTrusted));
        Check("fichier écriture TrustedInstaller refusée malgré liste ancêtres", () => !Accept("SY", $"(A;;0x40000000;;;{Installer})", true, fileTrusted));
        Check("fichier propriétaire System accepté", () => Accept("SY", "(A;;FA;;;SY)", true, fileTrusted));
        Check("SID service non configuré refusé", () => !RasProfileValidator.FileTrustedSids(Configured, Service).Contains(Service));
        Check("SID service différent non admis", () => !RasProfileValidator.FileTrustedSids(new HashSet<string>(Configured) { Service }, "S-1-5-18").Contains(Service));
        Check("SID service effectif explicitement configuré admis", () => RasProfileValidator.FileTrustedSids(new HashSet<string>(Configured) { Service }, Service).Contains(Service));
        Check("TrustedInstaller admis comme service uniquement si effectif et configuré", () => RasProfileValidator.FileTrustedSids(Configured, Installer).Contains(Installer));
        Check("DACL absente refusée", () => !RasProfileValidator.ProtectedDescriptor(new RawSecurityDescriptor("O:SY"), Configured, false));
        Check("DACL vide refusée", () => !RasProfileValidator.ProtectedDescriptor(new RawSecurityDescriptor("O:SYD:"), Configured, false));
        Check("ACL réelle C:\\ en lecture seule", () =>
        {
            var security = new DirectoryInfo(@"C:\").GetAccessControl();
            var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
            return RasProfileValidator.ProtectedDescriptor(descriptor, new HashSet<string> { "S-1-5-18", "S-1-5-32-544" }, false);
        });
        return (count, failures);
    }
}
