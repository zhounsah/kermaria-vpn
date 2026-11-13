// Test-only dependencies for the linked Agent admission source. The self-test
// exercises Request and Parse, never the unused driver lease/profile methods.
namespace Kermaria.Agent;
internal static class SessionLeaseProtocolLab { internal const ulong MinimumTtl = 1, MaximumTtl = ulong.MaxValue; }
internal sealed class DriverIdentityLab { internal ReadOnlyMemory<byte> Mac => default; }
internal sealed class AuthorizedSessionProfileLab
{
    internal bool Matches(DriverIdentityLab identity) => throw new NotSupportedException();
    internal string Organization => throw new NotSupportedException();
    internal string Hub => throw new NotSupportedException();
    internal uint Port => throw new NotSupportedException();
    internal ushort Vlan => throw new NotSupportedException();
}
