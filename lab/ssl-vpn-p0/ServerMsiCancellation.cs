using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ServerMsiCancellation
{
    private const uint ActionStart = 0x08000000;
    private const uint Progress = 0x0A000000;
    private const uint MessageTypeMask = 0xFF000000;
    private const uint ActionAndProgress = (1u << 8) | (1u << 10);
    private const int Cancel = 2;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int InstallerUi(IntPtr context, uint message, uint record);

    [DllImport("msi.dll")]
    private static extern uint MsiSetExternalUIRecord(InstallerUi callback, uint filters, IntPtr context,
        out IntPtr previous);

    [DllImport("msi.dll")]
    private static extern uint MsiSetInternalUI(uint level, IntPtr window);

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiEnableLogW(uint mode, string path, uint attributes);

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiInstallProductW(string package, string properties);

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiRecordGetStringW(uint record, uint field, StringBuilder value, ref uint length);

    public sealed class Result
    {
        public uint ExitCode { get; set; }
        public bool InstallExecuteObserved { get; set; }
        public bool InstallFilesObserved { get; set; }
        public bool CancellationRequested { get; set; }
    }

    public static Result Run(string package, string log)
    {
        var result = new Result();
        InstallerUi handler = (context, message, record) =>
        {
            uint kind = message & MessageTypeMask;
            if (kind == ActionStart && record != 0)
            {
                var name = new StringBuilder(128);
                uint length = (uint)name.Capacity;
                if (MsiRecordGetStringW(record, 2, name, ref length) == 0)
                {
                    if (name.ToString() == "InstallExecute") result.InstallExecuteObserved = true;
                    if (name.ToString() == "InstallFiles" && result.InstallExecuteObserved)
                        result.InstallFilesObserved = true;
                }
            }
            if (kind == Progress && result.InstallFilesObserved && !result.CancellationRequested)
            {
                result.CancellationRequested = true;
                return Cancel;
            }
            return 0;
        };
        uint previousUi = MsiSetInternalUI(2, IntPtr.Zero);
        try
        {
            if (MsiEnableLogW(0x1BFF, log, 2) != 0)
                throw new InvalidOperationException("Windows Installer logging could not be enabled.");
            IntPtr previousHandler;
            if (MsiSetExternalUIRecord(handler, ActionAndProgress, IntPtr.Zero, out previousHandler) != 0)
                throw new InvalidOperationException("Windows Installer callback could not be installed.");
            try
            {
                result.ExitCode = MsiInstallProductW(package, "REBOOT=ReallySuppress");
                return result;
            }
            finally
            {
                IntPtr removedHandler;
                MsiSetExternalUIRecord(null, 0, IntPtr.Zero, out removedHandler);
                GC.KeepAlive(handler);
            }
        }
        finally
        {
            MsiEnableLogW(0, null, 0);
            MsiSetInternalUI(previousUi, IntPtr.Zero);
        }
    }
}
