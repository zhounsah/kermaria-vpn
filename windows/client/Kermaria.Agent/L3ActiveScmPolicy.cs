namespace Kermaria.Agent;
internal static class L3ActiveScmPolicy
{
    internal static bool ValidStartType(bool active, int startType, bool canonical = false)
    {
        if (active && canonical)
            return startType is 2 or 3; // Automatic MSI startup or an explicit manual maintenance start.
        return startType == (active ? 2 : 3);
    }
}
