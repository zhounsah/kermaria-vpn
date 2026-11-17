// Shared update identity contract; configuration does not create any organization.
public sealed record Principal(string Name, string Role, string Organization);
public static class UpdateIdentity
{
    public static bool ValidId(string value) => value.Length is > 0 and <= 64 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    // The commercial adapter records the authenticated product administrator.
    // Keep this predicate equivalent to ProductConfiguration.Id without pulling
    // the configuration assembly into the minimal updater or changing LAB IDs.
    public static bool ValidActor(string value) =>
#if COMMERCIAL_UPDATE_MINIMAL
        value is { Length: > 0 and <= 128 } && System.Text.RegularExpressions.Regex.IsMatch(value,
            "^[A-Za-z0-9][A-Za-z0-9_.-]*$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
#else
        ValidId(value);
#endif
}
