using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Channels;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.TcpIngress;

// Non-distributed native component fixture. The launcher also verifies the
// Hyper-V guest UUID and its private switch before starting this program.
if (!OperatingSystem.IsWindows() || Environment.MachineName != "KVP-SPEED8-CLI" ||
    args is not ["--native-vip-component", var interfaceText] || !Guid.TryParseExact(interfaceText, "D", out var interfaceId))
    throw new InvalidOperationException("The explicitly scoped Windows lab guest and interface are required.");

var interfaces = NetworkInterface.GetAllNetworkInterfaces();
var selected = interfaces.Single(adapter => Guid.TryParse(adapter.Id, out var id) && id == interfaceId);
if (selected.OperationalStatus != OperationalStatus.Up ||
    !selected.Description.Contains("Hyper-V Network Adapter", StringComparison.OrdinalIgnoreCase) ||
    interfaces.Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
        .SelectMany(adapter => adapter.GetIPProperties().GatewayAddresses)
        .Any(gateway => gateway.Address.AddressFamily == AddressFamily.InterNetwork && !gateway.Address.Equals(IPAddress.Any)))
    throw new InvalidOperationException("The selected lab interface is not active and isolated.");

const string serviceAddress = "192.0.2.23";
var address = IPAddress.Parse(serviceAddress);
var vip = new CommercialIngressVip(serviceAddress, 24, interfaceId);
var directory = Path.Combine(@"C:\LAB_ONLY", "kvp-native-vip-" + Guid.NewGuid().ToString("N"));
StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
var scope = new IngressVipAdmissionScope(directory, "native-component", 1, "a", vip.IdentitySha256);
Guid? ReadActivation() => IngressVipAdmission.ReadActivation(scope);

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55));
var stop = timeout.Token;
var before = await WindowsHaAddress.Observe(vip, stop);
Require(before == IngressVipPresence.Absent, "The reserved lab alias must be absent before the test.");
using var backend = new TcpListener(IPAddress.Loopback, 0);
backend.Start();
var target = new Backend("lab-echo", (IPEndPoint)backend.LocalEndpoint);
var listeners = Channel.CreateUnbounded<IPEndPoint>();
var supervisor = VipIngressSupervisor.RunAsync(ReadActivation, (activation, lifetime) =>
{
    var options = new IngressOptions(new(address, 0), [target], 3, TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(4), AdmissionAllowed: () => ReadActivation() == activation);
    var ingress = new Ingress(options, () => new("lab-echo", [new("lab-echo", true, DateTimeOffset.UtcNow)]));
    return ingress.RunAsync(ep => listeners.Writer.TryWrite(ep), lifetime);
}, stop);

bool assignAttempted = false;
IngressVipPresence during;
IngressVipPresence afterRevocation;
IngressVipPresence afterWithdrawal;
try
{
    await Task.Delay(350, stop);
    Require(!listeners.Reader.TryRead(out _), "The VIP listener opened while admission was closed.");
    assignAttempted = true;
    await WindowsHaAddress.Assign(vip, stop);
    during = await WindowsHaAddress.Observe(vip, stop);
    Require(during == IngressVipPresence.Present, "Windows did not verify the exact active alias.");

    using var client = new TcpClient(AddressFamily.InterNetwork);
    using (IngressVipAdmission.Publish(scope))
    {
        var bound = await listeners.Reader.ReadAsync(stop);
        Require(bound.Address.Equals(address), "The relay bound an address other than the reserved alias.");
        await client.ConnectAsync(bound, stop);
        using var peer = await backend.AcceptTcpClientAsync(stop);
        byte[] sent = [0x51, 0x86, 0x2f, 0x49];
        byte[] received = new byte[sent.Length];
        await client.GetStream().WriteAsync(sent, stop);
        await peer.GetStream().ReadExactlyAsync(received, stop);
        Require(received.AsSpan().SequenceEqual(sent), "The backend did not receive the fixture bytes.");
        await peer.GetStream().WriteAsync(received, stop);
        Array.Clear(received);
        await client.GetStream().ReadExactlyAsync(received, stop);
        Require(received.AsSpan().SequenceEqual(sent), "The fixture return bytes were not relayed.");
    }

    Require(ReadActivation() is null, "The closed process lock still permits relay admission.");
    using var closed = CancellationTokenSource.CreateLinkedTokenSource(stop);
    closed.CancelAfter(TimeSpan.FromSeconds(4));
    try
    {
        Require(await client.GetStream().ReadAsync(new byte[1], closed.Token) == 0, "The revoked activation still relays data.");
    }
    catch (IOException) { /* A reset also confirms transport closure. */ }
    afterRevocation = await WindowsHaAddress.Observe(vip, stop);
    Require(afterRevocation == IngressVipPresence.Present, "The alias vanished before the separate withdrawal step.");
}
finally
{
    timeout.Cancel();
    try { await supervisor; }
    finally
    {
        if (assignAttempted)
        {
            // The exact scoped alias was absent initially. The production
            // adapter refuses to remove an address with other attributes.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(22));
            await WindowsHaAddress.Withdraw(vip, cleanup.Token);
        }
    }
}
using (var verification = new CancellationTokenSource(TimeSpan.FromSeconds(17)))
    afterWithdrawal = await WindowsHaAddress.Observe(vip, verification.Token);
Require(afterWithdrawal == IngressVipPresence.Absent, "The lab alias remains present after the withdrawal.");
Console.WriteLine(JsonSerializer.Serialize(new
{
    scope = "LAB_ONLY_SINGLE_WINDOWS_GUEST",
    before = before.ToString(), assigned = during.ToString(), relayRoundTrip = true,
    gateRevoked = true, aliasAfterRevocation = afterRevocation.ToString(), withdrawn = afterWithdrawal.ToString(),
    observedAtUtc = DateTimeOffset.UtcNow
}));

static void Require(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
