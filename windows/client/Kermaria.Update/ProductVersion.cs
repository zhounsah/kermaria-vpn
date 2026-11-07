using System.Globalization;

namespace Kermaria.Update;

// A deliberately limited canonical product version, independent from MSI ProductVersion.
public readonly record struct ProductVersion(int Major, int Minor, int Patch, int? Rc) : IComparable<ProductVersion>
{
    public static bool TryParse(string? value, out ProductVersion result)
    {
        result = default;
        if (value is null || value.Length > 64) return false;
        var pieces = value.Split("-rc.", StringSplitOptions.None);
        if (pieces.Length is < 1 or > 2) return false;
        var core = pieces[0].Split('.');
        if (core.Length != 3 || !Number(core[0], out int major) || !Number(core[1], out int minor) || !Number(core[2], out int patch)) return false;
        int? rc = null;
        if (pieces.Length == 2)
        {
            if (!Number(pieces[1], out int n) || n == 0) return false;
            rc = n;
        }
        result = new ProductVersion(major, minor, patch, rc);
        return true;
    }
    private static bool Number(string s, out int value)
    {
        value = 0;
        return s.Length > 0 && (s.Length == 1 || s[0] != '0') && s.All(char.IsAsciiDigit) &&
            int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }
    public int CompareTo(ProductVersion other)
    {
        int comparison = Major.CompareTo(other.Major);
        if (comparison == 0) comparison = Minor.CompareTo(other.Minor);
        if (comparison == 0) comparison = Patch.CompareTo(other.Patch);
        if (comparison != 0) return comparison;
        if (Rc is null) return other.Rc is null ? 0 : 1;
        return other.Rc is null ? -1 : Rc.Value.CompareTo(other.Rc.Value);
    }
}
