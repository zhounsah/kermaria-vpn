using Kermaria.NativeVpn;

namespace Kermaria.Agent;

internal static class ManagedNativeBootstrap
{
    internal static async Task<NativeObservation> ConfirmAsync(Func<Task> confirmAndValidateLease,
        Func<Task<NativeObservation>> observe, string protocol, uint index, string local)
    {
        await confirmAndValidateLease();
        var current = await observe();
        ActiveSessionEvidence.RequireNative(current,protocol,index,local);
        if (!current.Negotiated) throw new IOException("Négociation native absente après confirmation mTLS");
        return current;
    }
}
