using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;

// Shared by the transactional MSI action and the administrator-confirmed UI repair.
internal static class ClientAccessFile
{
    internal static byte[] ForAccount(SecurityIdentifier sid) => Serialize(sid, ReadMachineUuid());

    internal static byte[] Serialize(SecurityIdentifier sid, Guid machine)
    {
        if (sid.AccountDomainSid is null || machine == Guid.Empty)
            throw new InvalidDataException("A Windows account and a valid machine identity are required.");
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-client-control-v1", machineUuid = machine, allowedUserSids = new[] { sid.Value }
        });
    }

    internal static void PublishNew(string authorization, byte[] contents)
    {
        string temporary = authorization + "." + Guid.NewGuid().ToString("N") + ".pending";
        WritePrivateFile(temporary, contents);
        try { File.Move(temporary, authorization, overwrite: false); }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static Guid ReadMachineUuid()
    {
        using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var products = query.Get();
        var ids = products.Cast<ManagementObject>().Select(product =>
            Guid.TryParse(product["UUID"] as string, out var id) ? id : Guid.Empty).Take(2).ToArray();
        if (ids.Length != 1 || ids[0] == Guid.Empty)
            throw new InvalidDataException("The machine identity could not be determined.");
        return ids[0];
    }

    internal static void WritePrivateFile(string path, byte[] contents)
    {
        using var stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None,
            4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
        stream.Write(contents);
        stream.Flush(flushToDisk: true);
    }

}
