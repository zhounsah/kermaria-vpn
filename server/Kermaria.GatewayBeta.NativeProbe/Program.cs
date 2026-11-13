using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.GatewayBeta;
using Kermaria.NetworkAccess;

if(!OperatingSystem.IsWindows()||Environment.GetEnvironmentVariable("KVPN_GATEWAY_KERNEL_PROBE")!="LAB_ONLY"||args.Length!=7||
    !Environment.MachineName.StartsWith("KVP-",StringComparison.Ordinal)||Environment.MachineName!=args[0]||
    !Guid.TryParse(args[1],out var expected)||expected==Guid.Empty)throw new InvalidOperationException("VM LAB_ONLY explicite requise");
using(var identity=WindowsIdentity.GetCurrent())if(identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid)!=true)throw new UnauthorizedAccessException("SYSTEM requis");
using(var query=new System.Management.ManagementObjectSearcher("SELECT UUID,Vendor FROM Win32_ComputerSystemProduct")) {
    using var objects=query.Get();var rows=objects.Cast<System.Management.ManagementObject>().ToArray();
    if(rows.Length!=1||Guid.Parse((string)rows[0]["UUID"])!=expected)throw new InvalidDataException("UUID différent");
}
string owner=args[2];var client=IPAddress.Parse(args[3]);var gateway=IPAddress.Parse(args[4]);var target=IPAddress.Parse(args[5]);var pool=NetworkGrantVerifier.Prefix(args[6]);
if(!pool.Contains(client)||!pool.Contains(gateway)||pool.Contains(target)||!Directory.Exists(owner))throw new InvalidDataException("Topologie de test incohérente");
using var ping=new Ping();var baseline=await ping.SendPingAsync(target,3000);
if(baseline.Status!=IPStatus.Success)throw new IOException("Destination non joignable avant le test NAT");
var guid=Guid.NewGuid();int replies=0,packetCount=0;bool cleaned=false;
using(var device=WintunDevice.Load(Path.Combine(AppContext.BaseDirectory,"wintun.dll"),WintunDevice.OfficialAmd64Sha256)) {
    device.Open("KermariaGateway-KernelProbe",true,"KermariaGateway",guid);device.Start();
    using(var adapterQuery=new System.Management.ManagementObjectSearcher("SELECT GUID,PNPDeviceID,ServiceName,Name FROM Win32_NetworkAdapter")) {
        using var adapters=adapterQuery.Get();
        var meta=adapters.Cast<System.Management.ManagementObject>().Where(o=>Guid.TryParse(o["GUID"] as string,out var value)&&value==guid)
            .Select(o=>new {name=o["Name"] as string,pnp=o["PNPDeviceID"] as string,service=o["ServiceName"] as string}).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(new {phase="owned_adapter_identity",guid,metadata=meta}));
    }
    using(var network=WindowsGatewayNetworkBackend.Prepare(device.GetInterfaceIndex(),guid,gateway.ToString(),client.ToString(),pool.ToString(),"KermariaGatewayKernelProbe",owner)) {
        byte[] nonce=RandomNumberGenerator.GetBytes(16);byte[] packet=new byte[44];packet[0]=0x45;BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2,2),(ushort)packet.Length);packet[8]=64;packet[9]=1;client.GetAddressBytes().CopyTo(packet,12);target.GetAddressBytes().CopyTo(packet,16);packet[20]=8;packet[24]=0x4b;packet[25]=0x56;packet[27]=1;nonce.CopyTo(packet,28);
        static ushort Checksum(ReadOnlySpan<byte> bytes){uint sum=0;for(int i=0;i<bytes.Length;i+=2)sum+=(uint)((bytes[i]<<8)|(i+1<bytes.Length?bytes[i+1]:0));while(sum>65535)sum=(sum&65535)+(sum>>16);return (ushort)~sum;}
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10,2),Checksum(packet.AsSpan(0,20)));BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22,2),Checksum(packet.AsSpan(20)));
        if(!device.TryWritePacket(packet))throw new IOException("Injection Wintun refusée");
        var until=DateTimeOffset.UtcNow.AddSeconds(10);
        while(DateTimeOffset.UtcNow<until) {
            var next=device.TryReadPacket();if(next is null){await Task.Delay(10);continue;}packetCount++;
            if(next.Length==44&&next[0]==0x45&&next[9]==1&&next[20]==0&&next.AsSpan(12,4).SequenceEqual(target.GetAddressBytes())&&next.AsSpan(16,4).SequenceEqual(client.GetAddressBytes())&&next.AsSpan(28).SequenceEqual(nonce)){replies++;break;}
        }
    }
    cleaned=true;
}
Console.WriteLine(JsonSerializer.Serialize(new {mode="LAB_ONLY",layer="native_windows_wintun_nat_not_quic",computer=Environment.MachineName,expectedMachineUuid=expected,baseline=baseline.Status.ToString(),kernelPacketsObserved=packetCount,correlatedReplies=replies,cleanupCompleted=cleaned}));
if(replies!=1)Environment.ExitCode=1;
