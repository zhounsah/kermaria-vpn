using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

// LAB_ONLY: launch one of two exact verified client binaries in the already logged-on console session.
var guest = Environment.MachineName;
var expectedSid = guest switch {
    "KVP-P10D-C2" => "S-1-5-21-67227021-2980848525-1770505443-1001",
    "KVP-P10-NDISQ1" => "S-1-5-21-970465483-1468859008-545827334-500",
    _ => throw new InvalidOperationException("Not a permitted LAB_ONLY guest")
};
if (args.Length != 1 || args[0] is not ("wpf" or "cli-list"))
    throw new ArgumentException("Only wpf or cli-list LAB_ONLY targets are permitted");
var exe = args[0] == "wpf"
    ? @"C:\LAB_ONLY\KVP-WPF-mvp-20261104-1615\package\Kermaria.Client.exe"
    : @"C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615\package\Kermaria.PilotCli.Lab.exe";
var expectedHash = args[0] == "wpf"
    ? "FB409BC25FB8ADCAB8060BF7C5FB1E49739776A2BFAABE1B7EE8A88739315B27"
    : "7CA64BF88AE2E5CD18AE638734793B9B757E29A2EC1A0FDD9FA383C914312712";
if (!File.Exists(exe) || Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exe))) != expectedHash)
    throw new InvalidDataException("Client executable hash mismatch");
if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
    throw new UnauthorizedAccessException("Elevated lab administrator required");
uint session = Native.WTSGetActiveConsoleSessionId();
if (session == uint.MaxValue || session == 0) throw new InvalidOperationException("No active console session");
var processes = Process.GetProcessesByName("explorer").Where(p => p.SessionId == session).ToArray();
if (processes.Length != 1) throw new InvalidOperationException("Console explorer identity ambiguous");
using var explorer = processes[0];
if (!Native.OpenProcessToken(explorer.Handle, 0x0001 | 0x0002 | 0x0008, out var token))
    throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed");
try {
    using var identity = new WindowsIdentity(token);
    if (identity.User?.Value != expectedSid || !new WindowsPrincipal(identity).IsInRole(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null)))
        throw new UnauthorizedAccessException("Console SID/token mismatch");
    if (!Native.CreateEnvironmentBlock(out var environment, token, false))
        throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateEnvironmentBlock failed");
    try {
        var startup = new Native.StartupInfo { cb = Marshal.SizeOf<Native.StartupInfo>(), desktop = @"winsta0\default" };
        var cmd = new StringBuilder($"\"{exe}\"" + (args[0] == "cli-list" ? " list" : ""));
        if (!Native.CreateProcessAsUser(token, exe, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x00000400,
            environment, Path.GetDirectoryName(exe)!, ref startup, out var info))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUser failed");
        try { Console.WriteLine(JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow, guest, session, consoleSid = expectedSid,
            target = args[0], executableHash = expectedHash, processId = info.processId })); }
        finally { Native.CloseHandle(info.thread); Native.CloseHandle(info.process); }
    }
    finally { Native.DestroyEnvironmentBlock(environment); }
}
finally { Native.CloseHandle(token); }

internal static class Native
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct StartupInfo
    {
        internal int cb;
        internal string? reserved;
        internal string? desktop;
        internal string? title;
        internal int x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags;
        internal short showWindow, reserved2;
        internal IntPtr reserved2Ptr, stdInput, stdOutput, stdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessInfo { internal IntPtr process, thread; internal uint processId, threadId; }
    [DllImport("kernel32.dll")] internal static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("advapi32.dll", SetLastError = true)] internal static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)] internal static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);
    [DllImport("userenv.dll", SetLastError = true)] internal static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern bool CreateProcessAsUser(IntPtr token, string application, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
        IntPtr environment, string currentDirectory, ref StartupInfo startup, out ProcessInfo processInfo);
    [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
}
