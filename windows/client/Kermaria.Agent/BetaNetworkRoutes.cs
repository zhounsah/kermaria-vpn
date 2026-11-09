using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed class BetaNetworkRoutes : IDisposable
{
    private readonly IWindowsRouteApi api;
    private readonly uint index;
    private readonly IPAddress gateway;
    private readonly NativeIpv4Route transportRoute;
    private bool protectTransport;
    private readonly IPAddress transportAddress;
    private readonly Dictionary<string,NativeIpv4Route> owned=[];
    private bool disposed;
    private readonly WindowsRouteChangeSource changes;
    private readonly RouteValidationCache validation;
    [DllImport("iphlpapi.dll")] private static extern uint GetBestRoute(uint destination,uint source,out NativeIpv4Route row);
    internal BetaNetworkRoutes(uint index,IPAddress gateway,IPAddress transport,IWindowsRouteApi? api=null)
    {
        this.api=api??new WindowsRouteApi();this.index=index;this.gateway=gateway;this.transportAddress=transport;
        uint status=GetBestRoute(Number(transport),0,out var physical);
        if(status!=0)throw new Win32Exception((int)status);
        if(physical.InterfaceIndex==index)throw new InvalidDataException("Transport déjà dirigé dans le tunnel");
        uint destination=Number(transport);
        var candidates=this.api.List().Where(r=>r.InterfaceIndex==physical.InterfaceIndex&&(destination&r.Mask)==r.Destination)
            .OrderByDescending(r=>System.Numerics.BitOperations.PopCount(r.Mask)).ThenBy(r=>r.Metric1).ToArray();
        if(candidates.Length==0)throw new InvalidDataException("Route physique de transport non observée");
        physical=candidates[0];
        physical.Destination=Number(transport);physical.Mask=uint.MaxValue;physical.Policy=0;physical.Protocol=3;physical.Age=0;physical.Metric1=Math.Max(256,physical.Metric1);
        transportRoute=physical;
        changes=new WindowsRouteChangeSource();
        validation=new RouteValidationCache(CheckNative,()=>changes.Generation);
    }
    private void ProtectTransport()
    {
        if(protectTransport)return;
        var physical=transportRoute;
        var existing=this.api.List().Where(r=>r.Destination==physical.Destination&&r.Mask==physical.Mask).ToArray();
        if(existing.Length==0)Add("transport",physical);
        else if(existing.Any(r=>r.InterfaceIndex!=physical.InterfaceIndex||r.NextHop!=physical.NextHop))
            throw new InvalidDataException("Exception de transport ambiguë");
        protectTransport=true;
    }
    internal void Apply(NetworkGrant grant)
    {
        if(disposed)throw new ObjectDisposedException(nameof(BetaNetworkRoutes));
        if(grant.AllowedPrefixes.Any(p=>NetworkGrantVerifier.Prefix(p).Contains(transportAddress)))ProtectTransport();
        validation.Check(force:true);var desired=grant.AllowedPrefixes.ToHashSet(StringComparer.Ordinal);
        foreach(string prefix in desired.Except(owned.Keys,StringComparer.Ordinal)) {
            var network=NetworkGrantVerifier.Prefix(prefix);byte[] mask=new byte[4];
            for(int bit=0;bit<network.PrefixLength;bit++)mask[bit/8]|=(byte)(1<<(7-bit%8));
            // Prefer an existing directly attached subnet while keeping these specific routes above a default route.
            var row=new NativeIpv4Route{Destination=Number(network.BaseAddress),Mask=BitConverter.ToUInt32(mask),NextHop=Number(gateway),InterfaceIndex=index,Type=4,Protocol=3,Metric1=1024,Metric2=uint.MaxValue,Metric3=uint.MaxValue,Metric4=uint.MaxValue,Metric5=uint.MaxValue};
            Add(prefix,row);
        }
        foreach(string prefix in owned.Keys.Where(p=>p!="transport"&&!desired.Contains(p)).ToArray())Remove(prefix);
        validation.Check(force:true);
    }
    private void Add(string key,NativeIpv4Route row)
    {
        bool Identity(NativeIpv4Route r)=>r.Destination==row.Destination&&r.Mask==row.Mask&&r.NextHop==row.NextHop&&r.InterfaceIndex==row.InterfaceIndex&&r.Protocol==row.Protocol;
        if(api.List().Any(Identity))throw new InvalidDataException("Route non détenue déjà présente");
        owned.Add(key,row); // Record intention before a possibly ambiguous native effect.
        api.Create(row);
        var created=api.List().Where(Identity).ToArray();
        if(created.Length!=1)throw new InvalidDataException("Création de route non confirmée");
        owned[key]=created[0]; // Keep the exact kernel-normalized row for subsequent checks/removal.
    }
    internal void Check()
    {
        ObjectDisposedException.ThrowIf(disposed,this);
        validation.Check();
    }
    private void CheckNative()
    {
        var rows=api.List();
        foreach(var row in owned.Values)if(rows.Count(r=>Same(r,row))!=1)throw new InvalidDataException("Route possédée absente ou ambiguë");
        if(protectTransport&&!rows.Any(r=>r.Destination==transportRoute.Destination&&r.Mask==transportRoute.Mask&&r.InterfaceIndex==transportRoute.InterfaceIndex&&r.NextHop==transportRoute.NextHop))
            throw new InvalidDataException("Exception de transport perdue");
    }
    private void Remove(string key)
    {
        var row=owned[key];var matches=api.List().Where(r=>Same(r,row)).ToArray();
        if(matches.Length!=1)throw new InvalidDataException("Propriété de route incertaine ; nettoyage interdit");
        api.Delete(matches[0]);if(api.List().Any(r=>Same(r,row)))throw new IOException("Retrait de route non confirmé");owned.Remove(key);
    }
    public void Dispose()
    {
        if(disposed)return;disposed=true;
        try { foreach(string key in owned.Keys.Reverse().ToArray())Remove(key); }
        finally { changes.Dispose(); }
    }
    private static uint Number(IPAddress ip)=>BitConverter.ToUInt32(ip.GetAddressBytes());
    private static bool Same(NativeIpv4Route a,NativeIpv4Route b)=>a.Destination==b.Destination&&a.Mask==b.Mask&&a.NextHop==b.NextHop&&a.InterfaceIndex==b.InterfaceIndex&&a.Protocol==b.Protocol&&a.Type==b.Type&&a.Policy==b.Policy&&a.Metric1==b.Metric1;
}
