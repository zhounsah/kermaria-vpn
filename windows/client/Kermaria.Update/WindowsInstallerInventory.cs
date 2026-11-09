using System.Runtime.InteropServices;
using System.Text;

namespace Kermaria.Update;

// MSI identity comes from Windows Installer, never from uninstall display names.
internal static class WindowsInstallerInventory
{
    internal const string UpgradeCode = "{C31B33D4-78D9-4AAB-9850-59D24D32BE28}";
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiEnumRelatedProducts(string upgrade, uint reserved, uint index, StringBuilder product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiGetProductInfo(string product, string property, StringBuilder value, ref uint length);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern int MsiGetComponentPath(string product, string component, StringBuilder path, ref uint length);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiOpenDatabase(string path, IntPtr persist, out uint database);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiDatabaseOpenView(uint database, string query, out uint view);
    [DllImport("msi.dll")] private static extern uint MsiViewExecute(uint view, uint record);
    [DllImport("msi.dll")] private static extern uint MsiViewFetch(uint view, out uint record);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiRecordGetString(uint record, uint field, StringBuilder value, ref uint length);
    [DllImport("msi.dll")] private static extern uint MsiCloseHandle(uint handle);

    internal static (string ProductCode, Version Version) Installed() => Installed(UpdateProductProfile.Lab);
    internal static (string ProductCode, Version Version) Installed(UpdateProductProfile profile)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var products = new List<(string, Version)>();
        for (uint i = 0; ; i++)
        {
            var code = new StringBuilder(39); uint status = MsiEnumRelatedProducts(profile.UpgradeCode, 0, i, code);
            if (status == 259) break;
            if (status != 0 || !Guid.TryParseExact(code.ToString(), "B", out _)) throw new InvalidDataException("Inventaire MSI indisponible");
            var value = new StringBuilder(256); uint length = (uint)value.Capacity;
            if (MsiGetProductInfo(code.ToString(), "VersionString", value, ref length) != 0 || !TryMsiVersion(value.ToString(), out var version))
                throw new InvalidDataException("Version MSI installée indisponible");
            var assignment = new StringBuilder(16); uint assignmentLength = (uint)assignment.Capacity;
            if (MsiQueryProductState(code.ToString()) != 5 || MsiGetProductInfo(code.ToString(), "AssignmentType", assignment, ref assignmentLength) != 0 || assignment.ToString() != "1")
                throw new InvalidDataException("Produit MSI absent ou non installé pour la machine");
            products.Add((code.ToString(), version));
            if (products.Count > 1) throw new InvalidDataException("Produits MSI multiples");
        }
        return products.Count == 1 ? products[0] : throw new InvalidDataException("Produit MSI installé absent");
    }

    internal static (string ProductCode, Version Version) Package(string path) => Package(path, UpdateProductProfile.Lab);
    internal static (string ProductCode, Version Version) Package(string path, UpdateProductProfile profile)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (MsiOpenDatabase(path, IntPtr.Zero, out uint db) != 0) throw new InvalidDataException("Base MSI illisible");
        try
        {
            string property(string name)
            {
                if (MsiDatabaseOpenView(db, "SELECT `Value` FROM `Property` WHERE `Property`='" + name + "'", out uint view) != 0)
                    throw new InvalidDataException("Propriété MSI illisible");
                try
                {
                    if (MsiViewExecute(view, 0) != 0 || MsiViewFetch(view, out uint record) != 0) throw new InvalidDataException("Propriété MSI absente");
                    try
                    {
                        var value = new StringBuilder(256); uint length = (uint)value.Capacity;
                        if (MsiRecordGetString(record, 1, value, ref length) != 0) throw new InvalidDataException("Propriété MSI invalide");
                        return value.ToString();
                    }
                    finally { MsiCloseHandle(record); }
                }
                finally { MsiCloseHandle(view); }
            }
            var upgrade = property("UpgradeCode"); var code = property("ProductCode"); var versionText = property("ProductVersion");
            if (!Guid.TryParse(upgrade, out var u) || u != Guid.Parse(profile.UpgradeCode) || !Guid.TryParseExact(code, "B", out _) ||
                !TryMsiVersion(versionText, out var version)) throw new InvalidDataException("Identité MSI incorrecte");
            return (code, version);
        }
        finally { MsiCloseHandle(db); }
    }
    internal static bool TryMsiVersion(string text, out Version version)
    {
        version = new Version(0, 0, 0);
        var p = text.Split('.');
        if (p.Length != 3 || !p.All(s => s.Length > 0 && (s.Length == 1 || s[0] != '0') && s.All(char.IsAsciiDigit)) ||
            !int.TryParse(p[0], out int a) || !int.TryParse(p[1], out int b) || !int.TryParse(p[2], out int c) || a > 255 || b > 255 || c > 65535) return false;
        version = new Version(a, b, c); return true;
    }
    internal static bool OwnsServiceExecutables(string productCode) => OwnsServiceExecutables(productCode, UpdateProductProfile.Lab);
    internal static bool OwnsServiceExecutables(string productCode, UpdateProductProfile profile)
    {
        if (!OperatingSystem.IsWindows() || !Guid.TryParseExact(productCode, "B", out _)) return false;
        if (profile == UpdateProductProfile.Active)
        {
            var installed = Installed(profile);
            if (!string.Equals(installed.ProductCode, productCode, StringComparison.OrdinalIgnoreCase)) return false;
            profile = UpdateProductProfile.ActiveForVersion(installed.Version);
        }
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), profile.InstallDirectory);
        bool Owns(string component, string expected)
        {
            var path = new StringBuilder(1024); uint length = (uint)path.Capacity;
            return MsiGetComponentPath(productCode, component, path, ref length) == 3 &&
                string.Equals(path.ToString(), expected, StringComparison.OrdinalIgnoreCase) && File.Exists(expected);
        }
        return Owns(profile.AgentComponent, Path.Combine(root, profile.AgentRelativePath)) &&
            Owns(profile.UpdaterComponent, Path.Combine(root, profile.UpdaterRelativePath)) &&
            (profile != UpdateProductProfile.Active || Owns("{5DB59C3B-8EB2-4E71-8F43-4B3DBA9496C1}", Path.Combine(root, "host", "Kermaria.ServiceHost.exe")));
    }
    internal static void RequireUpgrade(string signedVersion, (string ProductCode, Version Version) installed,
        (string ProductCode, Version Version) candidate)
    {
        if (!TryMsiVersion(signedVersion, out var signed) || candidate.Version != signed ||
            candidate.Version <= installed.Version || string.Equals(candidate.ProductCode, installed.ProductCode, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Version MSI non supérieure ou non liée à l'ordre signé");
    }
}
