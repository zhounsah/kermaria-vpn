using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

// Diagnostic fixture only: no credentials, no admission request and no VPN claim.
if (!OperatingSystem.IsWindows() || Environment.MachineName != "KVP-P0-SERVER" ||
    Environment.GetEnvironmentVariable("KVP_TLS_P0_PROBE") != "LAB_ONLY")
    throw new UnauthorizedAccessException("Isolated P0 server required");
const string rootPin = "FC607942373415E48685C6F4D00214F3A475239E8D69D6BFB057526EF11BCFDD";
const string serverPin = "79D5AC2F2F019E1D0C56B7CC40E0EBF70F4D7B77712DF072C95AA6D17D9F8978";
using var root = X509CertificateLoader.LoadCertificateFromFile(@"C:\ProgramData\KermariaSSL-P0-PKI\p0-root.der");
if (!string.Equals(root.GetCertHashString(HashAlgorithmName.SHA256), rootPin, StringComparison.Ordinal))
    throw new AuthenticationException("P0 root mismatch");
async Task<(bool Connected, bool Callback, bool Pin, bool Chain, string Protocol, string Alpn, string Error)> Probe(
    SslProtocols protocol, string name, string pin)
{
    bool callback = false, pinOk = false, chainOk = false;
    string stage = "tcp";
    try
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 443), limit.Token);
        using var stream = new SslStream(new NetworkStream(socket, ownsSocket: false), false, (_, cert, chain, errors) =>
        {
            callback = true;
            chainOk = errors == SslPolicyErrors.None && chain is not null && chain.ChainElements.Count == 2 &&
                chain.ChainElements[^1].Certificate.GetCertHashString(HashAlgorithmName.SHA256) == rootPin;
            pinOk = cert is not null && Convert.ToHexString(SHA256.HashData(cert.GetRawCertData())) == pin;
            return chainOk && pinOk;
        });
        var chainPolicy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag, UrlRetrievalTimeout = TimeSpan.FromSeconds(5) };
        chainPolicy.CustomTrustStore.Add(root);
        chainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        stage = "tls";
        await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = name,
            EnabledSslProtocols = protocol, AllowTlsResume = false, CertificateChainPolicy = chainPolicy,
            ApplicationProtocols = [new SslApplicationProtocol("kermaria/4")] }, limit.Token);
        return (true, callback, pinOk, chainOk, stream.SslProtocol.ToString(),
            System.Text.Encoding.ASCII.GetString(stream.NegotiatedApplicationProtocol.Protocol.Span), "");
    }
    catch (Exception error) when (error is AuthenticationException or IOException or SocketException or OperationCanceledException)
    { return (false, callback, pinOk, chainOk, "", "", stage + ":" + error.GetType().Name); }
}
var before = await Probe(SslProtocols.Tls13, "vpn.ssl-p0.test", serverPin);
var old = await Probe(SslProtocols.Tls12, "vpn.ssl-p0.test", serverPin);
var wrongPin = await Probe(SslProtocols.Tls13, "vpn.ssl-p0.test", new string('0', 64));
var wrongName = await Probe(SslProtocols.Tls13, "wrong.ssl-p0.test", serverPin);
var after = await Probe(SslProtocols.Tls13, "vpn.ssl-p0.test", serverPin);
bool Valid((bool Connected, bool Callback, bool Pin, bool Chain, string Protocol, string Alpn, string Error) x) =>
    x.Connected && x.Callback && x.Pin && x.Chain && x.Protocol == "Tls13" && x.Alpn == "kermaria/4";
var evidence = new { computer = Environment.MachineName, utc = DateTimeOffset.UtcNow, scope = "LAB_ONLY_TLS_NO_VPN",
    before, tls12 = old, wrongPin, wrongName, after,
    positive = Valid(before) && Valid(after),
    tls12Refused = Valid(before) && Valid(after) && !old.Connected && old.Error.StartsWith("tls:", StringComparison.Ordinal),
    wrongPinRefused = Valid(before) && Valid(after) && !wrongPin.Connected && wrongPin.Callback && wrongPin.Chain && !wrongPin.Pin,
    wrongNameRefused = Valid(before) && Valid(after) && !wrongName.Connected && wrongName.Callback && !wrongName.Chain && wrongName.Pin };
// ValueTuple exposes fields; include them so negative results remain diagnosable.
Console.WriteLine(JsonSerializer.Serialize(evidence, new JsonSerializerOptions { IncludeFields = true }));
return evidence.positive && evidence.tls12Refused && evidence.wrongPinRefused && evidence.wrongNameRefused ? 0 : 1;
