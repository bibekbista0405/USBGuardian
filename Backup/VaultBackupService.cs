using System.Security.Cryptography;
using USBGuardian.Vault;
namespace USBGuardian.Backup;
public sealed class VaultBackupService
{
 private readonly VaultService svc; public VaultBackupService(VaultService? service=null)=>svc=service??new VaultService();
 public async Task CreateBackupAsync(string source,string dest,string pin,CancellationToken ct=default)=>await CopyVerified(source,dest,pin,ct);
 public async Task RestoreBackupAsync(string source,string dest,string pin,CancellationToken ct=default)=>await CopyVerified(source,dest,pin,ct);
 private async Task CopyVerified(string source,string dest,string pin,CancellationToken ct)
 {
  source=Path.GetFullPath(source);dest=Path.GetFullPath(dest);if(!File.Exists(source))throw new FileNotFoundException("Vault not found.");if(File.Exists(dest)||Directory.Exists(dest))throw new IOException("Destination exists; refusing to overwrite.");Directory.CreateDirectory(Path.GetDirectoryName(dest)!);var tmp=dest+".tmp-"+Guid.NewGuid().ToString("N");
  try{await svc.VerifyVaultAsync(source,pin,ct);await CopyFlush(source,tmp,ct);if(!await Equal(source,tmp,ct))throw new IOException("Copy differs from source.");await svc.VerifyVaultAsync(tmp,pin,ct);ct.ThrowIfCancellationRequested();File.Move(tmp,dest);}
  finally{if(File.Exists(tmp))try{File.Delete(tmp);}catch{}}
 }
 private static async Task CopyFlush(string s,string d,CancellationToken ct){await using var i=new FileStream(s,FileMode.Open,FileAccess.Read,FileShare.Read,1048576,FileOptions.Asynchronous);await using var o=new FileStream(d,FileMode.CreateNew,FileAccess.Write,FileShare.None,1048576,FileOptions.Asynchronous|FileOptions.WriteThrough);await i.CopyToAsync(o,1048576,ct);await o.FlushAsync(ct);o.Flush(true);}
 private static async Task<bool> Equal(string a,string b,CancellationToken ct){await using var x=File.OpenRead(a);await using var y=File.OpenRead(b);return CryptographicOperations.FixedTimeEquals(await SHA256.HashDataAsync(x,ct),await SHA256.HashDataAsync(y,ct));}
}
