using System.Diagnostics.Tracing;
namespace Kermaria.NativeGateway.Host;
[EventSource(Name="Kermaria-NativeGateway-Host")]
internal sealed class HostAudit : EventSource
{
 internal static readonly HostAudit Log=new();
 [Event(1,Level=EventLevel.Informational)] public void Resource(string operation,string key,long id)=>WriteEvent(1,operation,key,id);
 [Event(2,Level=EventLevel.Error)] public void Failure(string operation,long code)=>WriteEvent(2,operation,code);
}
