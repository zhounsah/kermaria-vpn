#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Kermaria.ProductionMigration
{
    // Read-only MSI APIs: never Win32_Product, configure, repair or uninstall.
    // https://learn.microsoft.com/windows/win32/api/msi/nf-msi-msienumproductsexw
    public sealed class MsiProductRecord
    {
        public string ProductCode { get; set; } = "";
        public string Name { get; set; } = "";
        public string Version { get; set; } = "";
        public string UserSid { get; set; } = "";
        public uint Context { get; set; }
    }
    public static class MsiProductInventory
    {
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint MsiEnumProductsExW(string? product, string? sid, uint context, uint index,
            StringBuilder code, out uint installedContext, StringBuilder installedSid, ref uint length);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint MsiGetProductInfoExW(string code, string? sid, uint context, string property,
            StringBuilder value, ref uint length);
        private static string Property(string code, string? sid, uint context, string property)
        {
            var buffer = new StringBuilder(1024); uint size = (uint)buffer.Capacity;
            uint error = MsiGetProductInfoExW(code, sid, context, property, buffer, ref size);
            if (error == 234 && size < 65536) { buffer = new StringBuilder(checked((int)size + 1)); size = (uint)buffer.Capacity; error = MsiGetProductInfoExW(code, sid, context, property, buffer, ref size); }
            if (error != 0) throw new InvalidDataException("MSI read-only property inventory unavailable: " + error);
            return buffer.ToString();
        }
        public static MsiProductRecord[] Read()
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
            var result = new List<MsiProductRecord>();
            // Same thread for the entire enumeration; Everyone + ALL contexts.
            for (uint index = 0; index < 100000; index++)
            {
                var code = new StringBuilder(39); var sid = new StringBuilder(256); uint length = (uint)sid.Capacity;
                uint error = MsiEnumProductsExW(null, "S-1-1-0", 7, index, code, out uint context, sid, ref length);
                if (error == 259) return result.ToArray();
                if (error == 234 && length < 4096) { sid = new StringBuilder(checked((int)length + 1)); length = (uint)sid.Capacity; error = MsiEnumProductsExW(null, "S-1-1-0", 7, index, code, out context, sid, ref length); }
                if (error != 0 || context is not (1 or 2 or 4)) throw new InvalidDataException("MSI all-context inventory unavailable: " + error);
                string? user = context == 4 ? null : sid.ToString();
                string name = Property(code.ToString(), user, context, "InstalledProductName");
                if (name.IndexOf("Kermaria", StringComparison.OrdinalIgnoreCase) < 0) continue;
                result.Add(new MsiProductRecord { ProductCode = code.ToString(), Context = context, UserSid = sid.ToString(), Name = name,
                    Version = Property(code.ToString(), user, context, "VersionString") });
            }
            throw new InvalidDataException("MSI inventory bound exceeded");
        }
    }
}
