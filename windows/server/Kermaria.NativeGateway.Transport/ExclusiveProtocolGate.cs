using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Transport;

public sealed record ExclusiveProtocolGateOptions(RrasTransportPlan Role, string OwnershipId, int MaxNativeLeases,
    string IkeDeviceName, string L2tpDeviceName)
{ public string? PrivateStateRoot { get; init; } }
public interface IExclusiveProtocolAuthority { void CheckOwnedRole(ExclusiveProtocolGateOptions options); }
public sealed record ExclusiveProtocolReceipt(Guid OwnerReceiptId, string Protocol, string OwnershipId,
    int Ikev2Ports, int L2tpPorts, string CryptoSnapshotSha256);
public sealed record ExclusiveProtocolGateStatus(string Mode,int MaxNativeLeases,bool Held,bool Quarantined,Guid? OwnerReceiptId,string? Protocol);
public sealed class ExclusiveProtocolLease : IAsyncDisposable
{
    private readonly ExclusiveProtocolGate owner;
    public ExclusiveProtocolReceipt Receipt { get; }
    internal ExclusiveProtocolLease(ExclusiveProtocolGate owner,ExclusiveProtocolReceipt receipt)=>(this.owner,Receipt)=(owner,receipt);
    private bool released;
    public async ValueTask DisposeAsync(){if(released)return;await owner.ReleaseExactAsync(Receipt,CancellationToken.None).ConfigureAwait(false);released=true;}
}

/// <summary>Host must enforce its single GLOBAL native lease across WG/RRAS before entering.
/// No foreign role adoption, no old Kermaria service or NAT changes, no arbitrary shell input.</summary>
public sealed class ExclusiveProtocolGate(ExclusiveProtocolGateOptions options, IExclusiveProtocolAuthority authority)
{
    private readonly SemaphoreSlim gate=new(1,1);
    private ExclusiveProtocolReceipt? active;
    private bool quarantined;
    public async Task<ExclusiveProtocolLease> AcquireAsync(string protocol,CancellationToken ct)
        =>new(this,await AcquireProtocolAsync(protocol,ct).ConfigureAwait(false));
    public ExclusiveProtocolGateStatus GetStatus()
    {
        var receipt=Volatile.Read(ref active);bool orphaned;
        try{orphaned=receipt is null&&(options.PrivateStateRoot is null||File.Exists(ReceiptPath));}catch{orphaned=true;}
        return new(options.MaxNativeLeases==1?"One":"Rejected",options.MaxNativeLeases,receipt is not null,Volatile.Read(ref quarantined)||orphaned,receipt?.OwnerReceiptId,receipt?.Protocol);
    }
    public async Task<ExclusiveProtocolReceipt> AcquireProtocolAsync(string protocol,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Validate();if(active is not null||quarantined)throw new InvalidOperationException("Rôle déjà détenu ou configuration ambiguë.");
            if(File.Exists(ReceiptPath)){quarantined=true;throw new InvalidOperationException("Reçu persistant préexistant : récupération exacte requise.");}
            var targets=TargetCounts(protocol);
            RequireEmpty();
            int ike=targets.Ike,l2tp=targets.L2tp;
            quarantined=true;
            var provisional=new ExclusiveProtocolReceipt(Guid.NewGuid(),protocol,options.OwnershipId,ike,l2tp,"");
            Persist(provisional,create:true);
            var hash=await ConfigureAsync(ike,l2tp,ct).ConfigureAwait(false);
            Validate();var snapshot=RequireEmpty();VerifyPorts(snapshot,ike,l2tp);
            active=provisional with{CryptoSnapshotSha256=hash};Persist(active,create:false);quarantined=false;
            return active;
        }
        finally{gate.Release();}
    }
    public async Task ReleaseExactAsync(ExclusiveProtocolReceipt receipt,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Validate();var persisted=ReadReceipt();
            if(receipt!=persisted||receipt.OwnershipId!=options.OwnershipId||receipt.CryptoSnapshotSha256.Length!=64||active is not null&&receipt!=active)
                throw new UnauthorizedAccessException("Reçu de rôle différent ou mutation partielle non résolue.");
            var snapshot=RequireEmpty();VerifyPorts(snapshot,receipt.Ikev2Ports,receipt.L2tpPorts);
            quarantined=true;
            string hash=await ConfigureAsync(0,0,ct).ConfigureAwait(false);
            if(hash!=receipt.CryptoSnapshotSha256)throw new InvalidOperationException("Politique crypto modifiée pendant détention du rôle.");
            VerifyPorts(RequireEmpty(),0,0);
            if(ReadReceipt()!=receipt)throw new UnauthorizedAccessException("Reçu remplacé pendant fermeture.");
            File.Delete(ReceiptPath);active=null;quarantined=false;
        }
        finally{gate.Release();}
    }
    private void Validate()
    {
        if(!OperatingSystem.IsWindowsVersionAtLeast(6,1))throw new PlatformNotSupportedException("Windows RRAS requis.");
        if(options.MaxNativeLeases!=1||string.IsNullOrWhiteSpace(options.OwnershipId)||options.OwnershipId.Length>128||
            string.IsNullOrWhiteSpace(options.IkeDeviceName)||string.IsNullOrWhiteSpace(options.L2tpDeviceName)||
            options.IkeDeviceName==options.L2tpDeviceName)throw new UnauthorizedAccessException("Mode global One et marqueurs natifs explicites requis.");
        authority.CheckOwnedRole(options);new WindowsRrasLifecyclePlatform().CheckLocalMachine(options.Role);
        CheckPrivateStateRoot();
    }
    private string ReceiptPath=>Path.Combine(options.PrivateStateRoot??throw new UnauthorizedAccessException("StateRoot requis."),"exclusive-protocol-owner.json");
    private void CheckPrivateStateRoot()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        string root=options.PrivateStateRoot??throw new UnauthorizedAccessException("StateRoot privé exact requis.");
        if(!Path.IsPathFullyQualified(root)||root.StartsWith(@"\\",StringComparison.Ordinal)||Path.GetFullPath(root)!=root||!Directory.Exists(root))throw new UnauthorizedAccessException("StateRoot local canonique existant requis.");
        for(string? node=root;node is not null;node=Path.GetDirectoryName(node))
        {
            if((File.GetAttributes(node)&FileAttributes.ReparsePoint)!=0)throw new UnauthorizedAccessException("StateRoot redirigé.");
            var acl=new DirectoryInfo(node).GetAccessControl();string owner=((SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier))!).Value;
            bool Trusted(string sid)=>sid is "S-1-5-18" or "S-1-5-32-544"||node!=root&&sid=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
            if(!Trusted(owner)||node==root&&!acl.AreAccessRulesProtected)throw new UnauthorizedAccessException("Propriétaire/ACL StateRoot refusés.");
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
                if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&!Trusted(((SecurityIdentifier)rule.IdentityReference).Value)&&
                    (node==root||((uint)rule.FileSystemRights&0x500D0150u)!=0))throw new UnauthorizedAccessException("StateRoot non privé ou ancêtre modifiable.");
        }
    }
    private void Persist(ExclusiveProtocolReceipt receipt,bool create)
    {
        CheckPrivateStateRoot();byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(receipt);
        using var f=new FileStream(ReceiptPath,create?FileMode.CreateNew:FileMode.Open,FileAccess.Write,FileShare.Read,4096,FileOptions.WriteThrough);
        f.SetLength(0);f.Write(bytes);f.Flush(true);
    }
    private ExclusiveProtocolReceipt ReadReceipt()
    {
        CheckPrivateStateRoot();if((File.GetAttributes(ReceiptPath)&FileAttributes.ReparsePoint)!=0)throw new UnauthorizedAccessException("Reçu redirigé.");
        using var f=new FileStream(ReceiptPath,FileMode.Open,FileAccess.Read,FileShare.Read);if(f.Length is <=0 or >8192)throw new InvalidDataException("Taille de reçu invalide.");
        byte[] bytes=new byte[checked((int)f.Length)];f.ReadExactly(bytes);
        var receipt=ManagedNativeContract.Read<ExclusiveProtocolReceipt>(bytes);
        var targets=TargetCounts(receipt.Protocol);
        if(receipt.OwnerReceiptId==Guid.Empty||receipt.Ikev2Ports!=targets.Ike||receipt.L2tpPorts!=targets.L2tp)throw new InvalidDataException("Reçu hors mode One.");
        return receipt;
    }
    private RrasRoleSnapshot RequireEmpty()
    {var s=RrasRoleSnapshotHelper.Read(options.Role);if(s.ConnectionCount!=0)throw new InvalidOperationException("Connexion native présente : bascule refusée.");return s;}
    internal static (int Ike,int L2tp) TargetCounts(string protocol)=>protocol switch {"ikev2"=>(1,0),"l2tp_ipsec"=>(0,1),"wireguard"=>(0,0),_=>throw new ArgumentException("Protocole exclusif invalide.")};
    private void VerifyPorts(RrasRoleSnapshot snapshot,int ike,int l2tp)=>VerifyNativeCounts(snapshot,options,ike,l2tp);
    internal static void VerifyNativeCounts(RrasRoleSnapshot snapshot,ExclusiveProtocolGateOptions options,int ike,int l2tp)
    {
        if(snapshot.Ports.Count(p=>p.DeviceName==options.IkeDeviceName)!=ike||snapshot.Ports.Count(p=>p.DeviceName==options.L2tpDeviceName)!=l2tp||
            snapshot.Ports.Any(p=>p.DeviceName!=options.IkeDeviceName&&p.DeviceName!=options.L2tpDeviceName))
            throw new InvalidOperationException("Comptages natifs MPR différents : aucun stage autorisé.");
    }
    private async Task<string> ConfigureAsync(int ike,int l2tp,CancellationToken ct)
    {
        Validate();
        var data=JsonSerializer.Serialize(new{Machine=options.Role.ServerMachineName,Uuid=options.Role.ServerSmbiosId,Ike=ike,L2tp=l2tp});
        string command="$ErrorActionPreference='Stop'; $j=[Console]::In.ReadLine(); & { param($j)\n"+Script+"\n} $j";
        var psi=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"WindowsPowerShell","v1.0","powershell.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        psi.Environment["PSModulePath"]=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"WindowsPowerShell","v1.0","Modules");
        foreach(var a in new[]{"-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(Encoding.Unicode.GetBytes(command))})psi.ArgumentList.Add(a);
        using var process=Process.Start(psi)??throw new InvalidOperationException("Configuration RRAS non démarrée.");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(30));
        Task<string> stdout=process.StandardOutput.ReadToEndAsync(deadline.Token),stderr=process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await process.StandardInput.WriteLineAsync(data.AsMemory(),deadline.Token);process.StandardInput.Close();
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            string output=await stdout,error=await stderr;
            if(process.ExitCode!=0||output.Length>8192||error.Length>8192)throw new InvalidOperationException("Configuration des ports RRAS refusée ; rôle en quarantaine.");
            using var doc=JsonDocument.Parse(output.Trim());
            if(doc.RootElement.GetProperty("Ike").GetInt32()!=ike||doc.RootElement.GetProperty("L2tp").GetInt32()!=l2tp||!doc.RootElement.GetProperty("CryptoUnchanged").GetBoolean())throw new InvalidDataException("Relecture des ports/crypto incohérente.");
            return doc.RootElement.GetProperty("CryptoHash").GetString()??throw new InvalidDataException("Empreinte crypto absente.");
        }
        catch{try{if(!process.HasExited)process.Kill(true);}catch{ }throw;}
    }
    private const string Script="""
$r=$j|ConvertFrom-Json
if(-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or $env:COMPUTERNAME -cne $r.Machine -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]$r.Uuid){throw 'Machine SYSTEM inattendue'}
Import-Module RemoteAccess
function CryptoSnapshot {
 $rows=@(foreach($type in @('IKEv2','L2TP')){$p=Get-VpnServerConfiguration -TunnelType $type;[ordered]@{Type=$type;Auth=[string]$p.AuthenticationTransformConstants;Cipher=[string]$p.CipherTransformConstants;DH=[string]$p.DHGroup;Encryption=[string]$p.EncryptionMethod;Integrity=[string]$p.IntegrityCheckMethod;PFS=[string]$p.PFSgroup;Custom=[string]$p.CustomPolicy;EncryptionType=[string]$p.EncryptionType}})
 ConvertTo-Json -InputObject $rows -Compress -Depth 4
}
$before=CryptoSnapshot
Set-VpnServerConfiguration -Ikev2Ports ([uint32]$r.Ike) -L2tpPorts ([uint32]$r.L2tp) -SstpPorts 0 -GrePorts 0 -Confirm:$false -WarningAction SilentlyContinue|Out-Null
foreach($name in @('WAN Miniport (PPTP)','WAN Miniport (PPPOE)')){& "$env:SystemRoot\System32\netsh.exe" ras set wanports "device=$name" rasinonly=disabled ddinout=disabled ddoutonly=disabled maxports=0|Out-Null;if($LASTEXITCODE -ne 0){throw 'Fermeture autre listener refusée'}}
$after=CryptoSnapshot
if($before -cne $after){throw 'Politique cryptographique modifiée'}
$p=Get-VpnServerConfiguration -TunnelType IKEv2
if([int]$p.Ikev2Ports -ne [int]$r.Ike -or [int]$p.L2tpPorts -ne [int]$r.L2tp -or [int]$p.SstpPorts -ne 0 -or [int]$p.GrePorts -ne 0){throw 'Comptages configurés différents'}
$sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($before)))).Replace('-','')}finally{$sha.Dispose()}
[ordered]@{Ike=[int]$r.Ike;L2tp=[int]$r.L2tp;CryptoUnchanged=$true;CryptoHash=$hash}|ConvertTo-Json -Compress
""";
}
