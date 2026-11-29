using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
namespace USBGuardian.Recovery;
public static class RecoveryKeyProtector
{
 public const int AnswerSaltSize=16, WrapNonceSize=12, WrappedKeySize=32, TagSize=16;
 public static string NormalizeAnswer(string answer)=>answer.Trim().Normalize(NormalizationForm.FormKC).ToUpperInvariant();
 public static byte[] DeriveRecoveryKey(string recoveryPin,IReadOnlyList<string> answers,byte[] salt)
 {
  if(string.IsNullOrWhiteSpace(recoveryPin)||recoveryPin.Length<8||recoveryPin.Length>128)throw new ArgumentException("Recovery PIN must be 8–128 characters.");
  if(answers is null||answers.Count!=4||answers.Any(string.IsNullOrWhiteSpace))throw new ArgumentException("Exactly four non-empty answers are required.");
  if(salt is null||salt.Length!=16)throw new ArgumentException("Invalid salt.");
  var combined=string.Join("\n",answers.Select((a,i)=>$"{i+1}:{NormalizeAnswer(a)}"))+"\nRECOVERY-PIN:"+recoveryPin;
  var argon=new Argon2id(Encoding.UTF8.GetBytes(combined)){Salt=salt,DegreeOfParallelism=2,Iterations=4,MemorySize=96*1024};return argon.GetBytes(32);
 }
 public static (byte[] nonce,byte[] wrappedMasterKey,byte[] tag) WrapMasterKey(byte[] recoveryKey,byte[] masterKey)
 {if(recoveryKey.Length!=32||masterKey.Length!=32)throw new ArgumentException("Expected 256-bit keys.");var n=RandomNumberGenerator.GetBytes(12);var c=new byte[32];var t=new byte[16];using var a=new AesGcm(recoveryKey,16);a.Encrypt(n,masterKey,c,t,"USBGuardian|recovery-slot|v1"u8);return(n,c,t);}
 public static byte[] UnwrapMasterKey(byte[] recoveryKey,byte[] nonce,byte[] wrappedMasterKey,byte[] tag)
 {if(recoveryKey.Length!=32||nonce.Length!=12||wrappedMasterKey.Length!=32||tag.Length!=16)throw new ArgumentException("Invalid slot.");var m=new byte[32];using var a=new AesGcm(recoveryKey,16);a.Decrypt(nonce,wrappedMasterKey,tag,m,"USBGuardian|recovery-slot|v1"u8);return m;}
}
