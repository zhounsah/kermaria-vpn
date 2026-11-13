using System;
using System.IO;
using System.Reflection.Metadata;
foreach(var p in args) {
 using var s = File.OpenRead(p); using var reader = MetadataReaderProvider.FromPortablePdbStream(s); var m = reader.GetMetadataReader();
 Console.WriteLine("PDB " + p);
 foreach (var h in m.Documents) { var d=m.GetDocument(h); Console.WriteLine(m.GetString(d.Name)+" | "+Convert.ToHexString(m.GetBlobBytes(d.Hash))); }
}
