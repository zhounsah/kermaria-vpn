using System.Runtime.InteropServices;

// LAB diagnostic only: names of this process's non-disk device file handles.
// No handle is duplicated, closed or modified; disk/key/pipe names are excluded.
static class NativeHandleSnapshot
{
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int kind, IntPtr buffer, int length, out int needed);
    [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr handle, int kind, IntPtr buffer, int length, out int needed);
    [DllImport("kernel32.dll")] static extern uint GetFileType(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)] struct Entry
    {
        public IntPtr Object;
        public UIntPtr ProcessId, Handle;
        public uint Access;
        public ushort Trace, Type;
        public uint Attributes, Reserved;
    }
    static string? Query(IntPtr handle, int kind)
    {
        IntPtr buffer = Marshal.AllocHGlobal(8192);
        try
        {
            if (NtQueryObject(handle, kind, buffer, 8192, out _) < 0) return null;
            int length = (ushort)Marshal.ReadInt16(buffer);
            IntPtr pointer = Marshal.ReadIntPtr(buffer, 8);
            long offset = pointer.ToInt64() - buffer.ToInt64();
            if (length == 0) return "";
            if (offset < 0 || offset + length > 8192) return null;
            return Marshal.PtrToStringUni(pointer, length / 2);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }
    internal static object Capture()
    {
        int size = 1 << 20;
        for (int attempt = 0; attempt < 6 && size <= 64 * 1024 * 1024; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQuerySystemInformation(64, buffer, size, out int needed);
                if (status == unchecked((int)0xc0000004)) { size = Math.Max(size * 2, needed + 65536); continue; }
                if (status < 0) return new { status, available = false };
                long count = Marshal.ReadIntPtr(buffer).ToInt64();
                int stride = Marshal.SizeOf<Entry>();
                if (count < 0 || count > (size - 16) / stride) throw new InvalidDataException("Invalid native handle snapshot");
                int owned = 0;
                var types = new Dictionary<string, int>();
                var devices = new List<string>();
                for (long i = 0; i < count; i++)
                {
                    var entry = Marshal.PtrToStructure<Entry>(IntPtr.Add(buffer, checked(16 + (int)i * stride)));
                    if (entry.ProcessId.ToUInt64() != (ulong)Environment.ProcessId) continue;
                    owned++;
                    var handle = new IntPtr(unchecked((long)entry.Handle.ToUInt64()));
                    string type = Query(handle, 2) ?? "unavailable";
                    types[type] = types.GetValueOrDefault(type) + 1;
                    if (type != "File" || GetFileType(handle) is 1 or 3) continue;
                    string? name = Query(handle, 1);
                    if (name is not null && name.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) &&
                        !name.Contains("Harddisk", StringComparison.OrdinalIgnoreCase) &&
                        !name.Contains("NamedPipe", StringComparison.OrdinalIgnoreCase) &&
                        !name.Contains("Mup", StringComparison.OrdinalIgnoreCase)) devices.Add(name);
                }
                return new { available = true, owned, types, deviceFiles = devices.Distinct().ToArray() };
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return new { available = false, reason = "bounded native snapshot size exceeded" };
    }
}
