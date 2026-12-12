using System.Diagnostics.Tracing;
namespace Kermaria.NativeGateway.Host;
[EventSource(Name="Kermaria-NativeGateway-Host")]
internal sealed class HostAudit : EventSource
{
 internal static readonly HostAudit Log=new();
 [Event(1,Level=EventLevel.Informational)] public void Resource(string operation,string key,long id)=>WriteEvent(1,operation,key,id);
 [Event(2,Level=EventLevel.Error)] public void Failure(string operation,long code)=>WriteEvent(2,operation,code);
 [Event(3, Level = EventLevel.Verbose)]
 public void WireGuardPeerObserved(string leaseId, string interfaceId, long observedUnixMs,
     long handshakeUnixMs, ulong txBytes, ulong rxBytes)
 {
     if (IsEnabled(EventLevel.Verbose, EventKeywords.None))
         WriteEvent(3, leaseId, interfaceId, observedUnixMs, handshakeUnixMs, txBytes, rxBytes);
 }
 [Event(4, Level = EventLevel.Verbose)]
 public void L2tpSocketIpsec2Observed(string leaseId, int apiError, bool secured, bool encrypted,
     ulong mainModeSaId, ulong quickModeSaId, uint negotiationError, string lookupContext)
 {
     if (IsEnabled(EventLevel.Verbose, EventKeywords.None))
         WriteEvent(4, leaseId, apiError, secured, encrypted, mainModeSaId, quickModeSaId, negotiationError, lookupContext);
 }
 [Event(5, Level = EventLevel.Verbose)]
 public void OpenVpnPeerObserved(string leaseId, string interfaceId, ulong interfaceLuid,
     uint processId, ulong processCreationFiletime, uint clientId, uint keyId, ulong receivedBytes, ulong sentBytes)
 {
     if (IsEnabled(EventLevel.Verbose, EventKeywords.None))
         WriteEvent(5, leaseId, interfaceId, interfaceLuid, processId, processCreationFiletime, clientId, keyId,
             receivedBytes, sentBytes);
 }

 [Event(6, Level = EventLevel.Informational)]
 public void OpenVpnAdmissionObserved(string leaseId, string phase)
     => WriteEvent(6, leaseId, phase);
}
