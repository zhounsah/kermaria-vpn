using System.Diagnostics.Tracing;

namespace Kermaria.NativeGateway.Policy;

[EventSource(Name = "Kermaria-NativeGateway-Policy")]
internal sealed class WfpAudit : EventSource
{
    internal static readonly WfpAudit Log = new();
    [Event(1, Level = EventLevel.Informational)]
    public void Resource(string operation, string key, long nativeId) => WriteEvent(1, operation, key, nativeId);
    [Event(2, Level = EventLevel.Error)]
    public void Failure(string operation, long nativeCode) => WriteEvent(2, operation, nativeCode);
}
