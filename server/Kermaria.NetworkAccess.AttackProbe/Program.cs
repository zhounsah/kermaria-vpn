using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Agent;

if(!OperatingSystem.IsWindows()||args.Length!=5||args[3]!="LAB_ONLY"||
    !Environment.MachineName.StartsWith("KVP-",StringComparison.Ordinal)||Environment.MachineName!=args[0]||!Guid.TryParse(args[1],out var expected)||expected==Guid.Empty)
    throw new InvalidOperationException("Sonde adversariale LAB_ONLY explicitement ciblée");
using(var id=WindowsIdentity.GetCurrent())if(id.User?.IsWellKnown(WellKnownSidType.LocalSystemSid)!=true)throw new UnauthorizedAccessException();
using(var q=new System.Management.ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct")){
    using var rows=q.Get();if(rows.Cast<System.Management.ManagementObject>().Count(o=>Guid.Parse((string)o["UUID"])==expected)!=1)throw new InvalidDataException("UUID différent");
}
var p=L3ActiveProfiles.Load().Single();var target=IPAddress.Parse(args[2]);
if(target.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork)throw new InvalidDataException("IPv4 requise");
using var root=LabServiceCertificates.Find(StoreName.Root,Convert.FromHexString(p.RootSha256),false);
using var certificate=LabServiceCertificates.Find(StoreName.My,Convert.FromHexString(p.ClientSha256),true);
using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(15));
await using var transport=await QuicTransportActive.ConnectAsync(new(IPAddress.Parse(p.TransportLocalIp),0),new(IPAddress.Parse(p.TransportRemoteIp),p.TransportRemotePort),
    p.ServerName,root,certificate,p.Organization,p.Hub,stop.Token,CandidateVpnRevocation.Load(p));
var admitted=transport.Admission;
if(admitted.Port!=p.Port||admitted.Vlan!=p.Vlan||!admitted.Mac.Span.SequenceEqual(Convert.FromHexString(p.LocalMac)))throw new InvalidDataException("Admission non liée");
byte[] nonce=RandomNumberGenerator.GetBytes(16);byte[] packet=new byte[44];packet[0]=0x45;BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2,2),44);packet[8]=64;packet[9]=1;
IPAddress.Parse(p.LocalIp).GetAddressBytes().CopyTo(packet,12);target.GetAddressBytes().CopyTo(packet,16);packet[20]=8;packet[24]=0x4b;packet[25]=0x44;packet[27]=1;nonce.CopyTo(packet,28);
static ushort Checksum(ReadOnlySpan<byte> bytes){uint sum=0;for(int i=0;i<bytes.Length;i+=2)sum+=(uint)((bytes[i]<<8)|(i+1<bytes.Length?bytes[i+1]:0));while(sum>65535)sum=(sum&65535)+(sum>>16);return (ushort)~sum;}
BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10,2),Checksum(packet.AsSpan(0,20)));BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22,2),Checksum(packet.AsSpan(20)));
byte[] frame=new byte[60];Convert.FromHexString(p.PeerMac).CopyTo(frame,0);Convert.FromHexString(p.LocalMac).CopyTo(frame,6);frame[12]=8;packet.CopyTo(frame,14);
await transport.WriteAsync(frame,stop.Token);
bool reply=false;using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(4));
try{while(true){var received=await transport.ReadAsync(timeout.Token);if(received is null)break;if(received.Length>=58&&received.AsSpan(42,16).SequenceEqual(nonce)){reply=true;break;}}}catch(OperationCanceledException)when(timeout.IsCancellationRequested){}
string result=JsonSerializer.Serialize(new{mode="LAB_ONLY",layer="native_authenticated_quic_forbidden_packet",target=target.ToString(),sent=true,correlatedReply=reply,clientCertificateSha256=p.ClientSha256,admissionRevision=admitted.Revision});
if(!Path.IsPathFullyQualified(args[4])||args[4].StartsWith(@"\\",StringComparison.Ordinal))throw new InvalidDataException("Sortie locale requise");
using(var output=new FileStream(args[4],FileMode.CreateNew,FileAccess.Write,FileShare.Read,4096,FileOptions.WriteThrough)){output.Write(System.Text.Encoding.UTF8.GetBytes(result));output.Flush(true);}
Console.WriteLine(result);
if(reply)Environment.ExitCode=1;
