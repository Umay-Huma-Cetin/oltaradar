using System.Security.Cryptography;

namespace OltaRadar.Security;

/// <summary>
/// Denetim kaydının anahtar çifti.
/// Uygulama kayıtları yalnızca ortak (public) anahtarla şifreler; bu anahtarla kayıt okunamaz.
/// Özel (private) anahtar yönetici şifresiyle (PBKDF2, 600.000 tur, AES-256) korunur.
/// Böylece uygulamayı kullanan kişi, kayıtların bulunduğu klasörü bulsa bile içeriği okuyamaz.
/// </summary>
public sealed class AuditKeyStore
{
    private const int KeySizeBits = 3072;
    private const int Pbkdf2Iterations = 600_000;
    public const int MinPasswordLength = 12;

    private readonly SecurityPaths _paths;

    public AuditKeyStore(SecurityPaths paths) => _paths = paths;

    public bool IsInitialized => File.Exists(_paths.PublicKeyFile) && File.Exists(_paths.PrivateKeyFile);

    /// <summary>Şifrenin kurallara uyup uymadığını kontrol eder. Uygunsa null, değilse açıklama döner.</summary>
    public static string? ValidatePassword(string password)
    {
        if (password.Length < MinPasswordLength) return $"Şifre en az {MinPasswordLength} karakter olmalı.";
        if (!password.Any(char.IsUpper) || !password.Any(char.IsLower)) return "Şifrede büyük ve küçük harf bulunmalı.";
        if (!password.Any(char.IsDigit)) return "Şifrede en az bir rakam bulunmalı.";
        if (password.All(char.IsLetterOrDigit)) return "Şifrede en az bir özel karakter (. ! ? * gibi) bulunmalı.";
        if (password.Distinct().Count() < 6) return "Şifre çok tekrarlı; daha çeşitli karakterler kullanın.";
        return null;
    }

    /// <summary>İlk kurulum: anahtar çiftini üretir ve özel anahtarı yönetici şifresiyle kilitler.</summary>
    public void Initialize(string adminPassword)
    {
        if (IsInitialized) throw new InvalidOperationException("Anahtarlar zaten oluşturulmuş.");
        var problem = ValidatePassword(adminPassword);
        if (problem is not null) throw new ArgumentException(problem);

        _paths.EnsureCreated();
        using var rsa = RSA.Create(KeySizeBits);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Pbkdf2Iterations);

        File.WriteAllText(_paths.PublicKeyFile, rsa.ExportSubjectPublicKeyInfoPem());
        File.WriteAllText(_paths.PrivateKeyFile, rsa.ExportEncryptedPkcs8PrivateKeyPem(adminPassword.AsSpan(), pbe));

        // Anahtarın parmak izi ayrı bir yerde saklanır; anahtar dosyaları değiştirilirse fark edilir.
        new HeadMirror(_paths).SetKeyFingerprint(Fingerprint(rsa));
    }

    /// <summary>Ortak anahtarın SHA-256 parmak izi.</summary>
    public static string Fingerprint(RSA rsa) => Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));

    /// <summary>
    /// Açılışta anahtarların durumunu denetler.
    /// Anahtarlar silinip "ilk kurulum" yeniden tetiklenerek yönetici yetkisi ele geçirilmeye çalışılırsa
    /// ya da anahtar dosyaları başkalarıyla değiştirilirse bunu yakalar.
    /// </summary>
    public KeyState CheckState()
    {
        var mirror = new HeadMirror(_paths);
        var pinned = mirror.KeyFingerprint;
        if (!IsInitialized)
            return pinned is null && !AnyAuditFiles() ? KeyState.NotInstalled : KeyState.KeysMissing;
        try
        {
            using var pub = LoadPublicKey();
            var actual = Fingerprint(pub);
            if (pinned is null)
            {
                // Parmak izi tutulmayan eski bir kurulum: şimdiki anahtar sabitlenir.
                mirror.SetKeyFingerprint(actual);
                return KeyState.Ok;
            }
            return string.Equals(pinned, actual, StringComparison.OrdinalIgnoreCase) ? KeyState.Ok : KeyState.KeyReplaced;
        }
        catch
        {
            return KeyState.KeyReplaced;
        }
    }

    private bool AnyAuditFiles() =>
        Directory.Exists(_paths.AuditDir) && Directory.EnumerateFiles(_paths.AuditDir, "audit-*.log").Any();

    /// <summary>Özel anahtarın, diskteki ortak anahtarla aynı çiftten olup olmadığını denetler.</summary>
    public bool PublicKeyMatches(RSA privateKey)
    {
        try
        {
            using var pub = LoadPublicKey();
            return pub.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(privateKey.ExportSubjectPublicKeyInfo());
        }
        catch
        {
            return false;
        }
    }

    public RSA LoadPublicKey()
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(_paths.PublicKeyFile));
        return rsa;
    }

    /// <summary>Şifre doğruysa özel anahtarı döndürür; yanlışsa null.</summary>
    public RSA? TryUnlockPrivateKey(string adminPassword)
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromEncryptedPem(File.ReadAllText(_paths.PrivateKeyFile), adminPassword.AsSpan());
            return rsa;
        }
        catch (CryptographicException)
        {
            rsa.Dispose();
            return null;
        }
    }

    /// <summary>Yönetici şifresini değiştirir; kayıtlar etkilenmez çünkü anahtar çifti aynı kalır.</summary>
    public bool ChangePassword(string oldPassword, string newPassword)
    {
        var problem = ValidatePassword(newPassword);
        if (problem is not null) throw new ArgumentException(problem);
        using var rsa = TryUnlockPrivateKey(oldPassword);
        if (rsa is null) return false;
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, Pbkdf2Iterations);
        File.WriteAllText(_paths.PrivateKeyFile, rsa.ExportEncryptedPkcs8PrivateKeyPem(newPassword.AsSpan(), pbe));
        return true;
    }
}

public enum KeyState
{
    NotInstalled,
    Ok,
    /// <summary>Kurulum yapılmış ama anahtar dosyaları silinmiş.</summary>
    KeysMissing,
    /// <summary>Anahtar dosyaları kurulumdakiyle aynı değil.</summary>
    KeyReplaced
}
