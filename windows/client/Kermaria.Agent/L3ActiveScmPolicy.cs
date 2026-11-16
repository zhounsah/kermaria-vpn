namespace Kermaria.Agent;
internal static class L3ActiveScmPolicy
{
    internal static bool ValidStartType(bool active, int startType, bool canonical = false) => startType == (active && !canonical ? 2 : 3);
}
