using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Kermaria.Agent;

internal static class NativeSocketBindingTests
{
    internal static void Run()
    {
        var address=IPAddress.Loopback;
        if(ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(address),ManagedNativeNetwork.Number(address),out var route)!=0)
            throw new IOException("Route loopback non observée");
        using var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
        ManagedNativeControlClient.BindNativeInterface(socket,route.InterfaceIndex,address,address);
        int actual=(int)(socket.GetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31)??throw new IOException());
        if(actual!=route.InterfaceIndex)throw new InvalidDataException("IP_UNICAST_IF non relu");
        foreach(uint wrong in new uint[]{0,route.InterfaceIndex+1})
        {
            try{ManagedNativeControlClient.BindNativeInterface(socket,wrong,address,address);throw new InvalidOperationException("Interface divergente acceptée");}
            catch(AuthenticationException){}
        }
        Console.WriteLine("PASS : Winsock Windows réel, IP_UNICAST_IF relu sur loopback et deux index divergents refusés ; aucun Connect/Send, aucun paquet ni route créée.");
    }
}
