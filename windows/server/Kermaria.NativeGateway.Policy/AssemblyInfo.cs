using System.Runtime.InteropServices;

// Ne jamais résoudre les DLL OS depuis un répertoire de travail ou un paquet client.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("Kermaria.NativeGateway.Policy.Tests")]
