using System.Security.Authentication;
using System.Net;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NativeVpn;
using Kermaria.ServiceProtocol;

internal static class MultiprotocolSessionTests
{
    internal static void Run()
    {
        int count=0;
        void Check(bool condition) { if(!condition)throw new Exception("Contrat multiprotocole violé");count++; }
        void Deny(Action action) { try{action();}catch(Exception e)when(e is AuthenticationException or InvalidDataException or IOException or InvalidOperationException){count++;return;}throw new Exception("Observation divergente acceptée"); }
        foreach(string protocol in new[]{VpnProtocols.Kermaria,VpnProtocols.Ikev2,VpnProtocols.L2tpIpsec,VpnProtocols.WireGuard})
        {
            var status=new ActiveSessionStatus("profile",protocol,"org","hub","S-1-5-21-1-2-3-1001");
            string transport=protocol==VpnProtocols.Kermaria?"quic_udp":protocol;
            var fact=new VpnSessionObservation(protocol,transport,"profile","org","hub",12,Guid.NewGuid().ToString(),"10.90.0.2",
                ["10.91.0.0/24"],[new("10.91.0.0/24","10.90.0.1",12)],["10.91.0.53"],100,200,null,DateTimeOffset.UtcNow.AddMinutes(1),4,"LAB_ONLY");
            Check(status.Read("Connected").Observation is null && status.Read("Connected").State=="Unverified");
            Deny(()=>status.Observe(fact with {Organization="other"}));
            Deny(()=>status.Observe(fact with {Hub="other"}));
            Deny(()=>status.Observe(fact with {ProfileId="other"}));
            Deny(()=>status.Observe(fact with {Protocol="sstp"}));
            Deny(()=>status.Observe(fact with {Transport="unknown"}));
            Deny(()=>status.Observe(fact with {InterfaceIndex=0}));
            Deny(()=>status.Observe(fact with {InterfaceId=Guid.Empty.ToString()}));
            status.Observe(fact);
            fact.AuthorizedPrefixes[0]="0.0.0.0/0";
            var snapshot=status.Read("Connected");
            Check(snapshot.Observation!.AuthorizedPrefixes.SequenceEqual(new[]{"10.91.0.0/24"}));
            snapshot.Observation.DnsServers[0]="1.1.1.1";
            Check(status.Read("Connected").Observation!.DnsServers[0]=="10.91.0.53");
            Check(status.Read("Connecting").Observation is null && status.Read("Disconnecting").Observation is null);
            Check(JsonSerializer.Deserialize<VpnSessionSnapshot>(JsonSerializer.Serialize(status.Read("Connected")))!.Observation!.Protocol==protocol);
            var configured=new ClientConnectionProfile("profile","Profil","vpn.example.test","org","",[],"Kerberos",protocol,"hub");
            var availability=ProtocolAvailability.Read([configured],status.Read("Connected")).Single(p=>p.Protocol==protocol);
            Check(availability.Authorization=="authorized_session" && availability.Gateway=="observed_session");
            var absent=ProtocolAvailability.Read([configured],null).Single(p=>p.Protocol==protocol);
            Check(absent.Implementation=="implemented" && absent.Configuration=="configured" && absent.Authorization=="unknown" && absent.Gateway=="unknown");
            status.End(new AuthenticationException("MustNeverAppearInDiagnostics"),false);
            var closed=status.Read("Faulted");
            Check(closed.Observation is null && closed.DisconnectReason=="authentication_or_security_failure");
            Check(!JsonSerializer.Serialize(closed).Contains("MustNeverAppearInDiagnostics"));
            Deny(()=>status.Observe(fact));
            Check(new ActiveSessionStatus("profile",protocol,"org","hub",null).Read("Connecting").AttemptId!=closed.AttemptId);
            var expired=new ActiveSessionStatus("profile",protocol,"org","hub",null);
            expired.Observe(fact with {AuthorizationExpiresAt=DateTimeOffset.UtcNow.AddSeconds(-1)});
            Check(expired.Read("Connected").State=="Unverified" && expired.Read("Connected").Observation is null);
        }
        var native=new NativeObservation("wireguard",true,12,"10.90.0.2",1,2,DateTimeOffset.UtcNow,"fixture");
        ActiveSessionEvidence.RequireNative(native,"wireguard",12,"10.90.0.2");count++;
        Deny(()=>ActiveSessionEvidence.RequireNative(native with {Protocol="ikev2"},"wireguard",12,"10.90.0.2"));
        Deny(()=>ActiveSessionEvidence.RequireNative(native with {InterfaceIndex=13},"wireguard",12,"10.90.0.2"));
        Deny(()=>ActiveSessionEvidence.RequireNative(native with {LocalAddress="10.90.0.3"},"wireguard",12,"10.90.0.2"));
        // Reject a mismatched native proof before querying any OS interface.
        // In particular IKEv2 must never publish counters/proof from WireGuard.
        foreach (var mismatched in new[] { native, native with { Protocol="ikev2", InterfaceIndex=13 },
            native with { Protocol="ikev2", LocalAddress="10.90.0.3" }, native with { Protocol="ikev2", Negotiated=false } })
        {
            try
            {
                ActiveSessionEvidence.Capture("ikev2","ikev2","profile","org","hub",12,"10.90.0.2",[],"LAB_ONLY",mismatched);
                throw new Exception("Preuve d'un autre transport publiée");
            }
            catch (AuthenticationException) { count++; }
        }
        foreach (var missing in new[] { (Protocol:"ikev2", Transport:"ikev2"), (Protocol:"ikev2", Transport:"wireguard"),
            (Protocol:"auto", Transport:"auto") })
        {
            try
            {
                ActiveSessionEvidence.Capture(missing.Protocol,missing.Transport,"profile","org","hub",12,"10.90.0.2",[],"LAB_ONLY");
                throw new Exception("Preuve native absente ou protocole inconnu accepté");
            }
            catch (AuthenticationException) { count++; }
        }
        foreach(string protocol in new[]{"ikev2","l2tp_ipsec","wireguard"})
        {
            var order=new List<string>();
            var actual=ManagedNativeBootstrap.ConfirmAsync(()=>{order.Add("mTLS_confirm_and_validate_signed_lease");return Task.CompletedTask;},
                ()=>{order.Add("native_observe");return Task.FromResult(native with {Protocol=protocol});},protocol,12,"10.90.0.2").GetAwaiter().GetResult();
            Check(actual.Negotiated && order.SequenceEqual(new[]{"mTLS_confirm_and_validate_signed_lease","native_observe"}));
            bool observed=false;
            Deny(()=>ManagedNativeBootstrap.ConfirmAsync(()=>Task.FromException(new AuthenticationException()),
                ()=>{observed=true;return Task.FromResult(native);},protocol,12,"10.90.0.2").GetAwaiter().GetResult());
            Check(!observed);
            Deny(()=>ManagedNativeBootstrap.ConfirmAsync(()=>Task.CompletedTask,
                ()=>Task.FromResult(native with {Protocol=protocol,Negotiated=false}),protocol,12,"10.90.0.2").GetAwaiter().GetResult());
            Deny(()=>ManagedNativeBootstrap.ConfirmAsync(()=>Task.CompletedTask,
                ()=>Task.FromResult(native with {Protocol=protocol,InterfaceIndex=13}),protocol,12,"10.90.0.2").GetAwaiter().GetResult());
        }
        foreach(string op in new[]{"SessionStatus","ProtocolStatus"})
        {
            var request=new L3ActiveControlRequest(1,new('A',64),op);
            Check(L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request),request.Challenge).Operation==op);
            Deny(()=>L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request with {Protocol="wireguard"}),request.Challenge));
        }
        Check(ProtocolAvailability.Read([],null).Where(p=>p.Protocol is "sstp" or "openvpn").All(p=>p.Authorization=="unknown" && p.Gateway=="unknown"));
        var defaults=new[]{IPAddress.Parse("fec0:0:0:ffff::1"),IPAddress.Parse("fec0:0:0:ffff::2"),IPAddress.Parse("fec0:0:0:ffff::3")};
        Check(ManagedNativeDns.ConfiguredIpv4(defaults,false).Length==0);
        Check(ManagedNativeDns.ConfiguredIpv4(defaults.Append(IPAddress.Parse("10.91.0.53")),false).Single().ToString()=="10.91.0.53");
        Deny(()=>ManagedNativeDns.ConfiguredIpv4(defaults,true));
        Deny(()=>ManagedNativeDns.ConfiguredIpv4([IPAddress.Parse("2001:db8::53")],false));
        Deny(()=>ManagedNativeDns.ConfiguredIpv4([IPAddress.Parse("fec0:0:0:ffff::4")],false));
        Console.WriteLine($"PASS : {count} assertions multiprotocoles sur fixtures ; isolation profil/organisation/hub, observation exacte, copies, fermeture, catalogue sans autorisation implicite. Aucun tunnel natif.");
    }
}
