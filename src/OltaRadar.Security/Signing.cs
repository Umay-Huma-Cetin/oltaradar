using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OltaRadar.Security;

/// <summary>
/// Yalnızca yöneticinin onaylayabileceği veriler için dijital imza (RSA-PSS, SHA-256).
/// İmza yönetici özel anahtarıyla atılır, uygulama ortak anahtarla doğrular.
/// Kullanıcı dosyayı değiştirebilir ama geçerli bir imza üretemez.
/// Her imza bir amaç etiketi taşır; bir amaç için atılan imza başka bir amaç için kullanılamaz.
/// </summary>
public static class Signer
{
    public static string Sign(RSA privateKey, string purpose, string content) =>
        Convert.ToBase64String(privateKey.SignData(Payload(purpose, content), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

    public static bool Verify(RSA publicKey, string purpose, string content, string? signature)
    {
        if (string.IsNullOrEmpty(signature)) return false;
        try
        {
            return publicKey.VerifyData(Payload(purpose, content), Convert.FromBase64String(signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch
        {
            return false;
        }
    }

    private static byte[] Payload(string purpose, string content) => Encoding.UTF8.GetBytes($"OltaRadar|{purpose}|{content}");
}

/// <summary>
/// Model onayı: modelin SHA-256 özeti yönetici tarafından imzalanır.
/// Model dosyası değiştirilirse, başka bir modelle değiştirilirse veya onaysızsa uygulama modeli hiç yüklemez.
/// (Değiştirilmiş bir model dosyasını yüklemek bile risklidir; doğrulama yüklemeden önce yapılır.)
/// </summary>
public static class ModelApproval
{
    private const string Purpose = "model-onayi";

    private static string FilePath(SecurityPaths paths) => Path.Combine(paths.Root, "model.approval");

    public static string Approve(SecurityPaths paths, RSA privateKey, string modelPath)
    {
        var sha = InputGuard.Sha256File(modelPath);
        paths.EnsureCreated();
        File.WriteAllText(FilePath(paths), sha + "|" + Signer.Sign(privateKey, Purpose, sha));
        return sha;
    }

    public static (bool Approved, string ActualSha256) Check(SecurityPaths paths, RSA publicKey, string modelPath)
    {
        var actual = InputGuard.Sha256File(modelPath);
        try
        {
            var p = File.ReadAllText(FilePath(paths)).Trim().Split('|');
            var ok = p.Length == 2
                     && string.Equals(p[0], actual, StringComparison.OrdinalIgnoreCase)
                     && Signer.Verify(publicKey, Purpose, p[0], p[1]);
            return (ok, actual);
        }
        catch
        {
            return (false, actual);
        }
    }
}

/// <summary>Yalnızca yöneticinin değiştirebildiği ayarlar. Yönetici imzası olmayan ayar dosyası yok sayılır.</summary>
public sealed class AppSettings
{
    private const string Purpose = "ayarlar";
    public const double DefaultThreshold = 0.5;

    public double Threshold { get; set; } = DefaultThreshold;
    public string? Signature { get; set; }

    private string Content => "esik=" + Threshold.ToString("R", CultureInfo.InvariantCulture);

    /// <summary>Ayarları yükler. Dosya varsa ama imzası geçersizse Tampered = true döner ve varsayılan ayarlar kullanılır.</summary>
    public static (AppSettings Settings, bool Tampered) Load(SecurityPaths paths, RSA publicKey)
    {
        if (!File.Exists(paths.SettingsFile)) return (new AppSettings(), false);
        try
        {
            var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(paths.SettingsFile));
            if (s is not null && s.Threshold is >= 0.05 and <= 0.95 && Signer.Verify(publicKey, Purpose, s.Content, s.Signature))
                return (s, false);
        }
        catch { }
        return (new AppSettings(), true);
    }

    public void Save(SecurityPaths paths, RSA privateKey)
    {
        if (Threshold is < 0.05 or > 0.95) throw new ArgumentOutOfRangeException(nameof(Threshold));
        Signature = Signer.Sign(privateKey, Purpose, Content);
        paths.EnsureCreated();
        File.WriteAllText(paths.SettingsFile, JsonSerializer.Serialize(this));
    }
}

/// <summary>
/// Uygulamanın eğitimde ve dış doğrulamada kullandığı veri dosyalarının değiştirilmediğini doğrular
/// (veri zehirleme saldırısına karşı). Her dosyanın SHA-256 özeti koda sabitlenmiştir.
/// </summary>
public static class DatasetIntegrity
{
    /// <summary>PhiUSIIL (URL ve label sütunları).</summary>
    public const string ExpectedSha256 = "C99A43450A0E7CF46598255A08DD21706FAC11DD7D71491CAF3D80657DCCE999";

    public static readonly IReadOnlyDictionary<string, string> Pinned = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["PhiUSIIL_Phishing_URL_Dataset.csv"] = ExpectedSha256,
        ["turkiye_egitim.csv"] = "F10248BBC30CFC29F4CC6E9FE8088846609AA3CC01DAAFCC65708EA7CAFE502A",
        ["dis_dogrulama.csv"] = "7885E9BBE7E878A5AA5677E5B9CC80ADA3FB413D8505913365354ACF3461FAB1",
        ["usom_zararli_baglantilar.txt"] = "8F981C7795CEDC2198CDDC31F0680A04F0745BA5F8850F0CE6207950EFC08CFD",
    };

    public static (bool Ok, string Actual) Verify(string path)
    {
        var actual = InputGuard.Sha256File(path);
        var expected = Pinned.GetValueOrDefault(Path.GetFileName(path));
        return (expected is not null && string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase), actual);
    }
}

/// <summary>
/// USOM listesinin bütünlüğü. Bir saldırgan listeden bir adresi silerek onu "temiz" gösterebilir; bu yüzden:
/// - Projeyle gelen liste sabitlenmiş özetiyle doğrulanır.
/// - Yönetici güncel bir liste yüklerse, liste güvenlik klasörüne kopyalanır ve yönetici anahtarıyla imzalanır.
/// İkisi de geçersizse liste kullanılmaz ve olay kaydedilir.
/// </summary>
public static class UsomListIntegrity
{
    private const string Purpose = "usom-listesi";

    public static string ManagedPath(SecurityPaths paths) => Path.Combine(paths.Root, "usom.txt");
    private static string ApprovalPath(SecurityPaths paths) => Path.Combine(paths.Root, "usom.approval");

    /// <summary>Kullanılacak listeyi seçer: önce yöneticinin imzaladığı güncel liste, sonra projeyle gelen liste.</summary>
    public static (string? Path, string Origin, bool Tampered) Resolve(SecurityPaths paths, RSA publicKey, string shippedPath)
    {
        var managed = ManagedPath(paths);
        var tampered = false;
        if (File.Exists(managed))
        {
            try
            {
                var p = File.ReadAllText(ApprovalPath(paths)).Trim().Split('|');
                var actual = InputGuard.Sha256File(managed);
                if (p.Length == 2 && string.Equals(p[0], actual, StringComparison.OrdinalIgnoreCase) && Signer.Verify(publicKey, Purpose, p[0], p[1]))
                    return (managed, "yönetici tarafından güncellenen liste", false);
            }
            catch { }
            tampered = true;
        }

        if (File.Exists(shippedPath) && DatasetIntegrity.Verify(shippedPath).Ok)
            return (shippedPath, "projeyle gelen liste", tampered);

        return (null, "", tampered || File.Exists(shippedPath));
    }

    /// <summary>Yöneticinin seçtiği güncel listeyi güvenlik klasörüne alır ve imzalar.</summary>
    public static string Import(SecurityPaths paths, RSA privateKey, string sourcePath)
    {
        paths.EnsureCreated();
        var managed = ManagedPath(paths);
        File.Copy(sourcePath, managed, overwrite: true);
        var sha = InputGuard.Sha256File(managed);
        File.WriteAllText(ApprovalPath(paths), sha + "|" + Signer.Sign(privateKey, Purpose, sha));
        return sha;
    }
}
