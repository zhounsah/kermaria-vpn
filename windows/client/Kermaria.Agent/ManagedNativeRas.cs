using System.Diagnostics;
using System.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.Ras;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal static class ManagedNativeRas
{
    private sealed record Draft(string Mode, Guid EntryId, string EntryName, string PhonebookPath);
    internal static async Task<INativeSession> StartAsync(ManagedNativeStage stage, byte[] secret, INativeAuthorization authorization, CancellationToken stop)
    {
        // Never reinterpret an unsupported protocol, including dormant SSTP, as L2TP.
        if (stage.Protocol is not ("ikev2" or "l2tp_ipsec")) throw new AuthenticationException("Protocole RAS non pris en charge");
        authorization.Check();
        string script = Path.Combine(AppContext.BaseDirectory, "Provisionner-Pbk-Managed.ps1");
        // AllSigned is enforced by the inbox host. No server-supplied script,
        // executable path, command text or execution-policy override is accepted.
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
        foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "AllSigned", "-File", script,
            "-Protocol", stage.Protocol, "-ServerName", stage.ServerName, "-LeaseId", stage.LeaseId.ToString("D"), "-Mode", ManagedNativeContract.Mode }) info.ArgumentList.Add(arg);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(35));
        using var process = Process.Start(info) ?? throw new IOException("Provisionneur RAS indisponible");
        string result;
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token); var error = process.StandardError.ReadToEndAsync(deadline.Token);
            await process.WaitForExitAsync(deadline.Token); result = await output; _ = await error;
            if (process.ExitCode != 0 || result.Length > 8192) throw new IOException("Provisionnement RAS refusé");
        }
        catch { if (!process.HasExited) process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); throw; }
        var draft = ManagedNativeContract.Read<Draft>(Encoding.UTF8.GetBytes(result));
        string name = "KVPN-MANAGED-" + stage.LeaseId.ToString("N");
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "KermariaVpnNativeState", stage.LeaseId.ToString("N"), name + ".pbk");
        if (draft.Mode != ManagedNativeContract.Mode || draft.EntryId == Guid.Empty || draft.EntryName != name || !draft.PhonebookPath.Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Résultat de provisionnement RAS divergent");
        authorization.Check();
        RasManagedProvisioning.DisableImplicitReconnect(expected, name, draft.EntryId, stage.LeaseId, authorization);
        string hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(expected)));
        using var password = new SecureString();
        if (stage.Protocol == "l2tp_ipsec")
        {
            char[] characters = new UTF8Encoding(false, true).GetChars(secret);
            try { if (characters.Length is < 20 or > 256 || characters.Any(char.IsControl)) throw new InvalidDataException("Secret technique invalide"); foreach (char c in characters) password.AppendChar(c); }
            finally { Array.Clear(characters); }
        }
        password.MakeReadOnly();
        var session = await WindowsRasEngine.StartAsync(new RasConfiguration
        {
            PhonebookPath = expected, PhonebookSha256 = hash, EntryName = name, EntryId = draft.EntryId, CampaignId = stage.LeaseId,
            ServerName = stage.ServerName, Protocol = stage.Protocol == "ikev2" ? RasVpnProtocol.Ikev2 : RasVpnProtocol.L2tp,
            Authentication = stage.Protocol == "ikev2" ? RasAuthentication.MachineCertificate : RasAuthentication.BrokeredMschapV2,
            UserName = stage.Protocol == "ikev2" ? null : stage.UserName, Domain = stage.Protocol == "ikev2" ? null : stage.Domain,
            Password = stage.Protocol == "ikev2" ? null : password, ExpectedPeerCertificateThumbprint = stage.ServerCertificateThumbprint,
            TrustedSids = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"]
        }, authorization, stop);
        return new OwnedSession(session, expected, hash);
    }
    private sealed class OwnedSession(INativeSession session, string path, string hash) : INativeSession
    {
        private bool disposed;
        public Task<NativeObservation> ObserveAsync(CancellationToken token) => session.ObserveAsync(token);
        public async ValueTask DisposeAsync()
        {
            if (disposed) return;
            await session.DisposeAsync();
            var file = new FileInfo(path); var directory = file.Directory!;
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0 || (directory.Attributes & FileAttributes.ReparsePoint) != 0 ||
                !Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).Equals(hash, StringComparison.Ordinal) || directory.GetFileSystemInfos().Length != 1)
                throw new IOException("PBK géré modifié ; nettoyage refusé");
            File.Delete(path); directory.Delete(); disposed = true;
        }
    }
}
