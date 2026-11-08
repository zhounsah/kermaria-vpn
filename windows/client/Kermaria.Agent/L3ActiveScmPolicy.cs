namespace Kermaria.Agent;
internal static class L3ActiveScmPolicy
{
    internal static bool ValidStartType(bool active, int startType) => startType == (active ? 2 : 3);
}
