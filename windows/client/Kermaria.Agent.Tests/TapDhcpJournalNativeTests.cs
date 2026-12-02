using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;

internal static class TapDhcpJournalNativeTests
{
#if TAP_DHCP_JOURNAL_STANDALONE
    private static void Main(string[] args)
    {
        if (args is ["--protected", var trustedRoot]) { RunProtected(Path.GetFullPath(trustedRoot)); return; }
        if (args.Length != 1) throw new ArgumentException("An isolated test directory is required");
        Run(Path.GetFullPath(args[0]));
    }
#endif
    // This mode is prepared for an elevated operator and an independently
    // trusted ancestor chain; it never opens a product journal or adapter.
    internal static void RunProtected(string root)
    {
        var parent = new DirectoryInfo(root); PilotProfilesLab.CheckDirectory(parent); L3ServiceLab.RequireDacl(parent.GetAccessControl());
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new DirectorySecurity(); security.SetOwner(admins); security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { admins, system }) security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        string run = Path.Combine(root, "tap-journal-test-" + Guid.NewGuid().ToString("N"));
        var directory = new DirectoryInfo(run); directory.Create(security);
        Guid interfaceId = Guid.NewGuid();
        var binding = new TapWindows6Binding(interfaceId, @"ROOT\TAP0901\0001", "020000000001");
        var baseline = new TapDhcpSnapshot(interfaceId, binding.MacHex, 7, true, false, "", 0, "", "0.0.0.0", "", 0, 0, [], []);
        var prepared = new TapDhcpJournal(Guid.NewGuid(), new string('A', 32), binding, 7, 100, "prepared", baseline, null);
        var lease = baseline with { MediaUp = true, Address = "192.0.2.10", Prefix = 24, Origin = "Dhcp",
            RegistryAddress = "192.0.2.10", Server = "192.0.2.1", Obtained = 100, Expires = 200 };
        using var journal = new TapDhcpProtectedJournal(run, interfaceId);
        if (journal.Read() is not null) throw new InvalidOperationException("New journal not empty");
        journal.Save(prepared);
        if (journal.Read()?.Phase != "prepared") throw new InvalidOperationException("Prepared record missing");
        try { using var other = new TapDhcpProtectedJournal(run, interfaceId); throw new InvalidOperationException("Duplicate journal lock accepted"); }
        catch (IOException) { }
        var owned = prepared with { Phase = "owned", Lease = lease };
        journal.Save(owned); journal.Save(owned with { Phase = "release_started" }); journal.Save(owned with { Phase = "released" });
        if (journal.Read()?.Phase != "released") throw new InvalidOperationException("Appended record missing");
        string journalPath = Path.Combine(run, "tap-dhcp-" + interfaceId.ToString("N") + ".json");
        using (var stream = new FileStream(journalPath, FileMode.Open, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { stream.SetLength(stream.Length - 1); stream.Flush(true); }
        try { _ = journal.Read(); throw new InvalidOperationException("Truncated protected journal accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        // A separate synthetic journal isolates the excessive-ACL case from
        // the truncated record above; both are retained as evidence.
        Guid secondId = Guid.NewGuid();
        var secondBinding = binding with { InterfaceId = secondId };
        var secondBaseline = baseline with { InterfaceId = secondId };
        using var broadJournal = new TapDhcpProtectedJournal(run, secondId);
        broadJournal.Save(prepared with { Binding = secondBinding, Baseline = secondBaseline });
        var file = new FileInfo(Path.Combine(run, "tap-dhcp-" + secondId.ToString("N") + ".json")); var acl = file.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.WriteData, AccessControlType.Allow));
        file.SetAccessControl(acl);
        try { _ = broadJournal.Read(); throw new InvalidOperationException("Broad protected journal ACL accepted"); }
        catch (InvalidDataException error) when (error.Message == "ACL de profil non fiable") { }
        Console.WriteLine("PASS protected journal append, reread, exclusive lock, truncated fixture and broad ACL refusal");
        Console.WriteLine("FIXTURE=" + run);
    }
    internal static void Run(string root)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(root) || !Directory.Exists(root))
            throw new InvalidDataException("Existing isolated Windows directory required");
        string run = Path.Combine(root, "native-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(run);
        var identity = Guid.NewGuid();
        try { using var journal = new TapDhcpProtectedJournal(run, identity); throw new Exception("Untrusted directory accepted"); }
        catch (InvalidDataException error) when (error.Message == "Propriétaire de profil non fiable") { }
        Console.WriteLine("PASS native journal rejects directory owned by ordinary account");

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var descriptor = new DirectorySecurity(); descriptor.SetOwner(admins); descriptor.SetAccessRuleProtection(true, false);
        descriptor.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
        descriptor.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
        PilotProfilesLab.CheckAcl(descriptor); L3ServiceLab.RequireDacl(descriptor);
        descriptor.AddAccessRule(new FileSystemAccessRule(world, FileSystemRights.WriteData, AccessControlType.Allow));
        try { PilotProfilesLab.CheckAcl(descriptor); throw new Exception("Untrusted writer accepted"); }
        catch (InvalidDataException error) when (error.Message == "ACL de profil non fiable") { }
        Console.WriteLine("PASS ACL validator rejects Everyone write on an admin-owned Windows security descriptor");

        string broadFile = Path.Combine(run, "broad-acl-fixture.txt"); File.WriteAllText(broadFile, "fixture");
        var broadInfo = new FileInfo(broadFile);
        var broadAcl = broadInfo.GetAccessControl(); broadAcl.SetAccessRuleProtection(true, false);
        using var currentIdentity = WindowsIdentity.GetCurrent();
        var current = currentIdentity.User ?? throw new InvalidOperationException("Windows SID unavailable");
        broadAcl.AddAccessRule(new FileSystemAccessRule(current, FileSystemRights.FullControl, AccessControlType.Allow));
        broadAcl.AddAccessRule(new FileSystemAccessRule(world, FileSystemRights.WriteData, AccessControlType.Allow));
        broadInfo.SetAccessControl(broadAcl);
        var observedAcl = broadInfo.GetAccessControl();
        if (!observedAcl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(rule =>
            rule.IdentityReference.Equals(world) && rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & FileSystemRights.WriteData) != 0))
            throw new Exception("Broad ACL was not observed on fixture file");
        try { PilotProfilesLab.CheckAcl(observedAcl); throw new Exception("Untrusted file ACL accepted"); }
        catch (InvalidDataException) { }
        // Change only the in-memory owner to isolate the broad-writer check;
        // the actual file owner remains unchanged.
        observedAcl.SetOwner(admins);
        try { PilotProfilesLab.CheckAcl(observedAcl); throw new Exception("Observed broad writer accepted"); }
        catch (InvalidDataException error) when (error.Message == "ACL de profil non fiable") { }
        Console.WriteLine("PASS native fixture exposes Everyone write; ACL validator rejects its observed writer");

        string link = Path.Combine(root, "reparse-link");
        if (!Directory.Exists(link) || (File.GetAttributes(link) & FileAttributes.ReparsePoint) == 0)
            throw new InvalidDataException("Pre-created reparse fixture missing");
        try { using var journal = new TapDhcpProtectedJournal(link, identity); throw new Exception("Reparse directory accepted"); }
        catch (InvalidDataException error) when (error.Message == "Chemin de profil redirigé ou absent") { }
        Console.WriteLine("PASS native journal rejects a directory junction");

        string lockFile = Path.Combine(run, "exclusive.lock");
        using (var held = new FileStream(lockFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            try { using var other = new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None); throw new Exception("Second exclusive handle opened"); }
            catch (IOException) { }
        }
        using (var reopened = new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
        Console.WriteLine("PASS Windows exclusive FileStream lock and release on a local fixture");

        var binding = new TapWindows6Binding(Guid.NewGuid(), @"ROOT\TAP0901\0001", "020000000001");
        var baseline = new TapDhcpSnapshot(binding.InterfaceId, binding.MacHex, 7, true, false,
            "", 0, "", "0.0.0.0", "", 0, 0, [], []);
        var lease = baseline with { MediaUp = true, Address = "192.0.2.10", Prefix = 24, Origin = "Dhcp",
            RegistryAddress = "192.0.2.10", Server = "192.0.2.1", Obtained = 100, Expires = 200 };
        var prepared = new TapDhcpJournal(Guid.NewGuid(), new string('A', 32), binding, 7, 100, "prepared", baseline, null);
        var owned = prepared with { Phase = "owned", Lease = lease };
        var pending = owned with { Phase = "release_started" };
        var released = owned with { Phase = "released" };
        string file = Path.Combine(run, "journal-copy.jsonl");
        var records = new[] { prepared, owned, pending, released };
        for (int i = 0; i < records.Length; i++)
        {
            byte[] line = JsonSerializer.SerializeToUtf8Bytes(records[i]);
            using (var stream = new FileStream(file, i == 0 ? FileMode.CreateNew : FileMode.Append,
                FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { stream.Write(line); stream.WriteByte((byte)'\n'); stream.Flush(true); }
            if (TapDhcpProtectedJournal.ParseJournal(File.ReadAllBytes(file)).Phase != records[i].Phase)
                throw new Exception("Appended fixture record not reread");
        }
        string torn = Path.Combine(run, "interrupted-copy.jsonl"); File.Copy(file, torn);
        using (var copy = new FileStream(torn, FileMode.Open, FileAccess.Write, FileShare.None))
        { copy.SetLength(copy.Length - 1); copy.Flush(true); }
        try { _ = TapDhcpProtectedJournal.ParseJournal(File.ReadAllBytes(torn)); throw new Exception("Truncated journal accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        string tornLine = Path.Combine(run, "interrupted-line-copy.jsonl");
        using (var stream = new FileStream(tornLine, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { stream.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(prepared) + "\n{\"Phase\":\n")); stream.Flush(true); }
        try { _ = TapDhcpProtectedJournal.ParseJournal(File.ReadAllBytes(tornLine)); throw new Exception("Malformed tail accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        string invalidUtf8 = Path.Combine(run, "interrupted-utf8-copy.jsonl");
        using (var stream = new FileStream(invalidUtf8, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { stream.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(prepared) + "\n")); stream.WriteByte(0xff); stream.WriteByte((byte)'\n'); stream.Flush(true); }
        try { _ = TapDhcpProtectedJournal.ParseJournal(File.ReadAllBytes(invalidUtf8)); throw new Exception("Invalid UTF-8 accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        byte[] duplicate = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(prepared).Replace("\"Phase\":\"prepared\"", "\"Phase\":\"prepared\",\"Phase\":\"owned\"") + "\n");
        try { _ = TapDhcpProtectedJournal.ParseJournal(duplicate); throw new Exception("Duplicate field accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        string backwards = JsonSerializer.Serialize(prepared) + "\n" + JsonSerializer.Serialize(owned) + "\n" + JsonSerializer.Serialize(prepared) + "\n";
        try { _ = TapDhcpProtectedJournal.ParseJournal(Encoding.UTF8.GetBytes(backwards)); throw new Exception("Journal rollback accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_invalid") { }
        Console.WriteLine("PASS native write-through append, parser reread, truncated copy, duplicate field and invalid transition");
        Console.WriteLine("FIXTURE=" + run);
    }
}
