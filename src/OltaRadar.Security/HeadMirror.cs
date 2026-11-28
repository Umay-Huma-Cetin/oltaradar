using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace OltaRadar.Security;

/// <summary>
/// Güvenlik klasöründen ayrı bir yerde tutulan ikinci kopya:
/// - zincir başı (son kaydın sırası ve özeti)
/// - kurulum işareti ve ortak anahtarın parmak izi
///
/// Kayıt klasörü tamamen silinirse ya da anahtarlar değiştirilirse bu kopya sayesinde fark edilir.
/// Windows'ta kullanıcı kayıt defterinde (HKCU\Software\OltaRadar\...), diğer sistemlerde kullanıcı klasöründe tutulur.
/// Her kurulum klasörü kendi anahtarını kullanır; testler gerçek kurulumu etkilemez.
/// </summary>
public sealed class HeadMirror
{
    private readonly string _id;

    public HeadMirror(SecurityPaths paths)
    {
        _id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(paths.Root).ToLowerInvariant())))[..16];
    }

    public void Write(long seq, string hash) => Set("ChainHead", $"{seq}|{hash}");

    public (long Seq, string Hash)? Read()
    {
        var v = Get("ChainHead");
        if (v is null) return null;
        var p = v.Split('|');
        return p.Length == 2 && long.TryParse(p[0], out var seq) ? (seq, p[1]) : null;
    }

    public void SetKeyFingerprint(string fingerprint) => Set("KeyFingerprint", fingerprint);

    public string? KeyFingerprint => Get("KeyFingerprint");

    /// <summary>Yönetici bilerek sıfırlamak isterse (README'de anlatılır).</summary>
    public void Clear()
    {
        try
        {
            if (OperatingSystem.IsWindows())
                Registry.CurrentUser.DeleteSubKeyTree($@"Software\OltaRadar\{_id}", throwOnMissingSubKey: false);
            else if (File.Exists(FilePath)) File.Delete(FilePath);
        }
        catch { }
    }

    private string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".oltaradar-mirror", _id + ".txt");

    private void Set(string name, string value)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.CurrentUser.CreateSubKey($@"Software\OltaRadar\{_id}");
                key.SetValue(name, value);
                return;
            }
            var all = ReadFile();
            all[name] = value;
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllLines(FilePath, all.Select(kv => $"{kv.Key}={kv.Value}"));
        }
        catch { }
    }

    private string? Get(string name)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.CurrentUser.OpenSubKey($@"Software\OltaRadar\{_id}");
                return key?.GetValue(name) as string;
            }
            return ReadFile().GetValueOrDefault(name);
        }
        catch
        {
            return null;
        }
    }

    private Dictionary<string, string> ReadFile() =>
        File.Exists(FilePath)
            ? File.ReadAllLines(FilePath).Select(l => l.Split('=', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1])
            : new();
}
