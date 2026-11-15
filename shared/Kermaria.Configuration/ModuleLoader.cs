using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Collections.Concurrent;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Diagnostics;

namespace Kermaria.Configuration;

public sealed record ModuleInstallation(string AssemblyPath,string AssemblySha256,string SignerCertificateSha256,string TypeName);
public static class ModuleLoader
{
    public static IProductModule Load(ModuleInstallation request,ProductConfiguration config) => throw new InvalidDataException("A complete package manifest is required");
    public static IProductModule LoadPackage(PackageManifest package,ProductConfiguration config) => LoadPackageCore(package,config,UpdatePackageAuthenticode.Verify);
    internal static IProductModule LoadPackageCore(PackageManifest package,ProductConfiguration config,Action<string,FileStream,string> verifySignature)
    {
        ProductConfiguration.ValidatePackage(package,config.TrustAnchors);
        if(!Path.GetExtension(package.EntryPoint).Equals(".dll",StringComparison.OrdinalIgnoreCase)||package.Files.Single(x=>x.FileName.Equals(package.EntryPoint,StringComparison.OrdinalIgnoreCase)).Native)throw new InvalidDataException("Managed SDK entry must be an authenticated DLL");
        if(package.Files.Any(x=>x.Native&&!Path.GetExtension(x.FileName).Equals(".dll",StringComparison.OrdinalIgnoreCase)))throw new InvalidDataException("Native code must be an authenticated DLL");
        StorageSecurity.Verify(package.RootDirectory,false);
        var declared=package.Files.ToDictionary(x=>x.FileName,StringComparer.OrdinalIgnoreCase);
        var actual=Directory.GetFileSystemEntries(package.RootDirectory).Select(Path.GetFileName).ToArray();
        if(actual.Length!=declared.Count||actual.Any(x=>x is null||!declared.ContainsKey(x)))throw new InvalidDataException("Package contains missing or undeclared dependencies");
        var locks=new List<FileStream>();
        try{
            foreach(var item in declared.Values){string path=Path.Combine(package.RootDirectory,item.FileName);StorageSecurity.Verify(path,false);var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);locks.Add(file);if(file.Length is <1 or >268435456||!string.Equals(Convert.ToHexString(SHA256.HashData(file)),item.Sha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Dependency digest mismatch");if(Path.GetExtension(path).Equals(".dll",StringComparison.OrdinalIgnoreCase)||Path.GetExtension(path).Equals(".exe",StringComparison.OrdinalIgnoreCase))verifySignature(path,file,item.SignerCertificateSha256);}
            foreach(var item in declared.Values.Where(x=>x.Native))ValidateNativeClosure(Path.Combine(package.RootDirectory,item.FileName),package.RootDirectory,declared);
            var context=new PackageContext(package.RootDirectory,declared);
            try{var assembly=context.LoadFromAssemblyPath(Path.Combine(package.RootDirectory,package.EntryPoint));var type=assembly.GetType(package.TypeName,true)!;if(type.IsAbstract||!typeof(IProductModule).IsAssignableFrom(type)||type.GetConstructor(Type.EmptyTypes) is null)throw new InvalidDataException("Module SDK contract mismatch");var module=(IProductModule)Activator.CreateInstance(type)!;return module is IDataAdmissionProvider provider?new AdmissionHandle(module,provider,context,locks):new ModuleHandle(module,context,locks);}catch{context.Unload();throw;}
        }catch{foreach(var file in locks)file.Dispose();throw;}
    }
    private static IEnumerable<string> NativeImports(string path)
    {
        using var stream=File.OpenRead(path);using var image=new PEReader(stream);var header=image.PEHeaders.PEHeader??throw new InvalidDataException("Native PE header missing");
        var imports=new List<string>();
        void Table(int rva,int size,bool delay)
        {
            if(rva==0||size==0)return;int stride=delay?32:20;var reader=image.GetSectionData(rva).GetReader();
            for(int i=0;i<4096&&i*stride<size;i++)
            {
                var entry=reader.ReadBytes(stride);if(entry.All(x=>x==0))return;
                uint name=BitConverter.ToUInt32(entry,delay?4:12);
                if(delay&&(BitConverter.ToUInt32(entry,0)&1)==0)throw new InvalidDataException("Non-RVA delay imports unsupported");
                var text=image.GetSectionData(checked((int)name)).GetReader();var bytes=new List<byte>();
                while(bytes.Count<=260){byte next=text.ReadByte();if(next==0)break;bytes.Add(next);}
                string dependency=System.Text.Encoding.ASCII.GetString(bytes.ToArray());
                if(dependency.Length is <1 or >260||dependency!=Path.GetFileName(dependency))throw new InvalidDataException("Unsafe native import");imports.Add(dependency);
            }
        }
        // Delay-load helpers perform later name-based searches outside the
        // initial LoadLibraryEx flags. Until a dedicated isolated native host
        // supports them, fail closed rather than authenticate unused metadata.
        if(header.DelayImportTableDirectory.RelativeVirtualAddress!=0||header.DelayImportTableDirectory.Size!=0)throw new InvalidDataException("Delayed native imports require a separately supported isolated native host");
        Table(header.ImportTableDirectory.RelativeVirtualAddress,header.ImportTableDirectory.Size,false);return imports;
    }
    private static void ValidateNativeClosure(string path,string root,Dictionary<string,ModulePackageFile> files)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        foreach(string dependency in NativeImports(path))
        {
            if(files.TryGetValue(dependency,out var item)){if(!item.Native)throw new InvalidDataException("Transitive native dependency kind mismatch");string expected=Path.Combine(root,dependency);foreach(ProcessModule loaded in Process.GetCurrentProcess().Modules)if(loaded.ModuleName.Equals(dependency,StringComparison.OrdinalIgnoreCase)&&!loaded.FileName.Equals(expected,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Native dependency name already loaded from another package; host restart required");continue;}
            if(dependency.StartsWith("api-ms-win-",StringComparison.OrdinalIgnoreCase)||dependency.StartsWith("ext-ms-win-",StringComparison.OrdinalIgnoreCase))continue;
            string system=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),dependency);
            if(!File.Exists(system))throw new InvalidDataException("Undeclared transitive native dependency");
            // Windows loader may reuse an existing basename before searching.
            foreach(ProcessModule loaded in Process.GetCurrentProcess().Modules)if(loaded.ModuleName.Equals(dependency,StringComparison.OrdinalIgnoreCase)&&!loaded.FileName.Equals(system,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Native dependency already loaded from another package");
        }
    }
    private sealed class PackageContext(string root,Dictionary<string,ModulePackageFile> files):AssemblyLoadContext(isCollectible:true)
    {
        private static readonly object NativeLoadGate=new();
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr LoadLibraryExW(string path,IntPtr file,uint flags);
        private IntPtr Native(string path)
        {
            lock(NativeLoadGate)
            {
                // Recheck at actual load, not only package installation. A
                // different stopped package may have loaded this basename.
                foreach(var item in files.Values.Where(x=>x.Native))ValidateNativeClosure(Path.Combine(root,item.FileName),root,files);
                foreach(ProcessModule loaded in Process.GetCurrentProcess().Modules)if(loaded.ModuleName.Equals(Path.GetFileName(path),StringComparison.OrdinalIgnoreCase)&&!loaded.FileName.Equals(path,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Native basename collision at activation; host restart required");
                var handle=LoadLibraryExW(path,IntPtr.Zero,0x100|0x800);if(handle==IntPtr.Zero)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());return handle;
            }
        }
        private static readonly HashSet<string> Framework=((string?)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")??"").Split(Path.PathSeparator).Select(x=>Path.GetFileNameWithoutExtension(x)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        protected override Assembly? Load(AssemblyName name)
        {
            if(name.Name==typeof(IProductModule).Assembly.GetName().Name)return typeof(IProductModule).Assembly;
            if(Framework.Contains(name.Name??""))return null;
            string filename=(name.Name??throw new FileNotFoundException())+".dll";
            if(!files.TryGetValue(filename,out var item)||item.Native)throw new FileNotFoundException("Undeclared managed module dependency");
            return LoadFromAssemblyPath(Path.Combine(root,filename));
        }
        protected override IntPtr LoadUnmanagedDll(string name)
        {
            if(name!=Path.GetFileName(name))throw new DllNotFoundException("Native dependency path forbidden");
            string filename=Path.HasExtension(name)?name:name+".dll";
            if(files.TryGetValue(filename,out var item)){if(!item.Native)throw new DllNotFoundException("Native dependency kind mismatch");return Native(Path.Combine(root,filename));}
            if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
            string system=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),filename);
            if(!File.Exists(system))throw new DllNotFoundException("Undeclared native dependency");
            return Native(system);
        }
    }
    private class ModuleHandle(IProductModule inner,AssemblyLoadContext context,List<FileStream> locks):IProductModule
    {
        public string Id=>inner.Id;public string Version=>inner.Version;public bool RequiresDataAdmission=>inner.RequiresDataAdmission;
        public Task StartAsync(System.Text.Json.JsonElement settings,CancellationToken stop)=>inner.StartAsync(settings,stop);
        public Task StopAsync(CancellationToken stop)=>inner.StopAsync(stop);
        public async ValueTask DisposeAsync(){try{await inner.DisposeAsync();}finally{context.Unload();foreach(var file in locks)file.Dispose();}}
    }
    private sealed class AdmissionHandle(IProductModule inner,IDataAdmissionProvider provider,AssemblyLoadContext context,List<FileStream> locks):ModuleHandle(inner,context,locks),IDataAdmissionProvider
    {public Task<bool> VerifyCurrentPolicyAsync(ProductConfiguration configuration,CancellationToken stop)=>provider.VerifyCurrentPolicyAsync(configuration,stop);}
}
