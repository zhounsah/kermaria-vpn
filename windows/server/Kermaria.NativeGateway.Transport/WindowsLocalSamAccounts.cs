using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.NetManagement;
using Windows.Win32.Security;
using Windows.Win32.Security.Authentication.Identity;

namespace Kermaria.NativeGateway.Transport;

[SupportedOSPlatform("windows6.1")]
internal static class WindowsLocalSamAccounts
{
    internal static unsafe void RefuseDomainController()
    {
        byte* buffer = null;
        try
        {
            Check(PInvoke.NetServerGetInfo(default(PWSTR), 101, &buffer), "Lecture du rôle SAM");
            if (buffer == null || (((uint)((SERVER_INFO_101*)buffer)->sv101_type) & 0x18) != 0)
                throw new UnauthorizedAccessException("Création SAM interdite sur contrôleur de domaine.");
        }
        finally { if (buffer != null) PInvoke.NetApiBufferFree(buffer); }
    }
    internal static unsafe CreatedLocalSamAccount Create(Guid leaseId, DateTimeOffset expiresAt)
    {
        RefuseDomainController();
        string name = "kvp_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        string marker = "Kermaria.NativeGateway:" + leaseId.ToString("N");
        char[] password = new char[49];
        byte[] random = RandomNumberGenerator.GetBytes(32);
        byte[]? secret = null;
        LocalSamAccount? account = null;
        try
        {
            "Aa1!".AsSpan().CopyTo(password);
            if (!Convert.TryToBase64Chars(random, password.AsSpan(4, 44), out int written) || written != 44) throw new InvalidOperationException("Encodage du secret impossible.");
            // NUL tail for the native call. No managed string containing the password is created.
            fixed (char* user = name, comment = marker, pass = password)
            {
                var data = new USER_INFO_4
                {
                    usri4_name = new PWSTR(user), usri4_password = new PWSTR(pass), usri4_comment = new PWSTR(comment),
                    usri4_priv = (USER_PRIV)1, usri4_flags = (USER_ACCOUNT_FLAGS)(0x200 | 1 | 2),
                    usri4_acct_expires = checked((uint)expiresAt.ToUnixTimeSeconds()), usri4_max_storage = uint.MaxValue,
                    usri4_primary_group_id = 513
                };
                Check(PInvoke.NetUserAdd(default(PCWSTR), 4, (byte*)&data, null), "Création du compte technique local");
            }
            // Keep the account disabled unless SID ownership and logon restrictions can be established.
            account = ReadOwned(name, marker, null);
            Rights(account, remove: false);
            AddToTransportGroup(account);
            SetFlags(account, disabled: false);
            secret = new byte[Encoding.UTF8.GetByteCount(password.AsSpan(0, 48))];
            Encoding.UTF8.GetBytes(password.AsSpan(0, 48), secret);
            return new(account, secret);
        }
        catch (Exception failure)
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (account is not null)
            {
                try { SetFlags(account, disabled: true); Delete(account); }
                catch (Exception cleanup) { throw new AggregateException("Création SAM et nettoyage incomplets ; compte désactivé à contrôler.", failure, cleanup); }
            }
            // If SID readback failed, no blind deletion by name; newly-created account remains disabled.
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(random); CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan())); }
    }
    internal static unsafe void Renew(LocalSamAccount account, DateTimeOffset expiresAt)
    {
        RefuseDomainController(); _ = ReadOwned(account.UserName, account.OwnershipMarker, account.Sid);
        fixed (char* name = account.UserName)
        {
            var data = new USER_INFO_1017 { usri1017_acct_expires = checked((uint)expiresAt.ToUnixTimeSeconds()) };
            Check(PInvoke.NetUserSetInfo(default(PCWSTR), new PCWSTR(name), 1017, (byte*)&data, null), "Renouvellement SAM local");
        }
    }
    internal static unsafe void SetFlags(LocalSamAccount account, bool disabled)
    {
        RefuseDomainController(); _ = ReadOwned(account.UserName, account.OwnershipMarker, account.Sid);
        fixed (char* name = account.UserName)
        {
            var data = new USER_INFO_1008 { usri1008_flags = (USER_ACCOUNT_FLAGS)(0x200 | 1 | (disabled ? 2 : 0)) };
            Check(PInvoke.NetUserSetInfo(default(PCWSTR), new PCWSTR(name), 1008, (byte*)&data, null), "État SAM local");
        }
    }
    internal static void Delete(LocalSamAccount account)
    {
        RefuseDomainController(); _ = ReadOwned(account.UserName, account.OwnershipMarker, account.Sid);
        SetFlags(account, disabled: true);
        Rights(account, remove: true);
        _ = ReadOwned(account.UserName, account.OwnershipMarker, account.Sid);
        Check(PInvoke.NetUserDel(null, account.UserName), "Suppression du compte technique local");
    }
    private static unsafe LocalSamAccount ReadOwned(string name, string marker, string? expectedSid)
    {
        byte* buffer = null;
        try
        {
            Check(PInvoke.NetUserGetInfo(null, name, 4, out buffer), "Lecture du compte technique local");
            if (buffer == null) throw new InvalidDataException("Compte SAM absent.");
            var data = *(USER_INFO_4*)buffer;
            string sid = new SecurityIdentifier((nint)data.usri4_user_sid.Value).Value;
            if (data.usri4_comment.ToString() != marker || (expectedSid is not null && expectedSid != sid) ||
                name.Length != 20 || !name.StartsWith("kvp_", StringComparison.Ordinal))
                throw new UnauthorizedAccessException("Propriété du compte technique modifiée.");
            return new(name, sid, marker);
        }
        finally { if (buffer != null) PInvoke.NetApiBufferFree(buffer); }
    }
    private static unsafe void Rights(LocalSamAccount account, bool remove)
    {
        var attributes = new LSA_OBJECT_ATTRIBUTES { Length = checked((uint)Marshal.SizeOf<LSA_OBJECT_ATTRIBUTES>()) };
        LSA_HANDLE policy = default;
        Check(PInvoke.LsaNtStatusToWinError(PInvoke.LsaOpenPolicy(null, &attributes, 0x810, &policy)), "Ouverture LSA locale");
        try
        {
            var sid = new SecurityIdentifier(account.Sid);
            byte[] sidBytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(sidBytes, 0);
            fixed (byte* bytes = sidBytes)
            {
                if (remove)
                    Check(PInvoke.LsaNtStatusToWinError(PInvoke.LsaRemoveAccountRights(policy, new PSID(bytes), new BOOLEAN(true), null, 0)), "Nettoyage des droits du compte technique");
                else foreach (string right in new[] { "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyBatchLogonRight", "SeDenyServiceLogonRight" })
                {
                    fixed (char* text = right)
                    {
                        var value = new LSA_UNICODE_STRING { Buffer = new PWSTR(text), Length = checked((ushort)(right.Length * 2)), MaximumLength = checked((ushort)((right.Length + 1) * 2)) };
                        Check(PInvoke.LsaNtStatusToWinError(PInvoke.LsaAddAccountRights(policy, new PSID(bytes), &value, 1)), "Restriction des ouvertures de session du compte technique");
                    }
                }
            }
        }
        finally { PInvoke.LsaClose(policy); }
    }
    private static unsafe void AddToTransportGroup(LocalSamAccount account)
    {
        const string group = "KermariaNativeTransport";
        _ = ReadOwned(account.UserName, account.OwnershipMarker, account.Sid);
        byte* buffer = null;
        uint error = PInvoke.NetLocalGroupGetInfo(null, group, 1, out buffer);
        if (buffer != null) { PInvoke.NetApiBufferFree(buffer); buffer = null; }
        if (error == 2220) // NERR_GroupNotFound: create only the explicitly named technical local group.
        {
            fixed (char* name = group, comment = "Comptes techniques temporaires Kermaria Native Transport")
            {
                var data = new LOCALGROUP_INFO_1 { lgrpi1_name = new PWSTR(name), lgrpi1_comment = new PWSTR(comment) };
                error = PInvoke.NetLocalGroupAdd(default(PCWSTR), 1, (byte*)&data, null);
            }
            if (error != 0)
            {
                uint read = PInvoke.NetLocalGroupGetInfo(null, group, 1, out buffer);
                if (buffer != null) { PInvoke.NetApiBufferFree(buffer); buffer = null; }
                if (read != 0) Check(error, "Création du groupe technique SAM local");
            }
        }
        else Check(error, "Lecture du groupe technique SAM local");
        var sid = new SecurityIdentifier(account.Sid); byte[] bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes, 0);
        fixed (byte* pointer = bytes)
        fixed (char* name = group)
        {
            var member = new LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid = new PSID(pointer) };
            Check(PInvoke.NetLocalGroupAddMembers(default(PCWSTR), new PCWSTR(name), 0, (byte*)&member, 1), "Association au groupe NPS technique local");
        }
        // Group is shared and never deleted; deleting the owned user removes only its membership.
    }
    private static void Check(uint error, string operation) { if (error != 0) throw new Win32Exception((int)error, operation); }
}
