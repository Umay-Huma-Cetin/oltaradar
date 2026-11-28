using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OltaRadar.Security;

public enum AuditEventType
{
    UygulamaBasladi,
    UygulamaKapandi,
    ModelDogrulandi,
    ModelButunlukHatasi,
    TekilAnaliz,
    TopluAnaliz,
    GirdiReddedildi,
    RaporDisaAktarildi,
    YoneticiGirisi,
    YoneticiGirisBasarisiz,
    YoneticiKilitlendi,
    EsikDegisti,
    KayitlarDisaAktarildi,
    YoneticiSifresiDegisti,
    ButunlukUyarisi,
    BeklenmeyenHata,
    // Yeni olaylar her zaman sona eklenir; eski kayıtlardaki sayısal değerler değişmesin.
    ModelEgitildi,
    KurulumTamamlandi,
    ModelOnaylandi,
    ModelOnaysiz,
    AyarlarKurcalanmis,
    KayitYazilamadi,
    VeriSetiDogrulanamadi,
    TehditPaylasildi,
    UsomListesiGuncellendi
}

public sealed class AuditEvent
{
    public long Seq { get; set; }
    public DateTime TimestampUtc { get; set; }
    public AuditEventType Type { get; set; }
    public string User { get; set; } = "";
    public string Machine { get; set; } = "";
    public string AppVersion { get; set; } = "";
    public Dictionary<string, string> Data { get; set; } = new();

    public string Summary => string.Join("  ·  ", Data.Select(kv => $"{kv.Key}: {kv.Value}"));
}

/// <summary>
/// Değiştirilemez ve okunamaz denetim kaydı.
///
/// Her kayıt satırı:  sıra | zaman | önceki satırın SHA-256 özeti | şifreli içerik
///
/// - İçerik: her olay için rastgele AES-256-GCM anahtarı üretilir; bu anahtar RSA-OAEP ile ortak anahtara sarılır.
///   GCM etiketi içeriğin tek bir baytının bile değiştirilmesini yakalar.
/// - Zincir: her satır bir öncekinin özetini taşır. Bir satır silinir, araya eklenir veya değiştirilirse zincir kırılır.
/// - Zincir başı (chain.head): son satırın özeti ayrıca tutulur; sondan satır silinmesi de böylece fark edilir.
/// - Kayıt yazımı hiçbir zaman uygulamayı durdurmaz; hata olursa sessizce geçilir.
/// </summary>
public sealed class AuditLogger : IDisposable
{
    private const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";
    private readonly SecurityPaths _paths;
    private readonly RSA _publicKey;
    private readonly object _lock = new();
    private readonly string _appVersion;
    private long _seq;
    private string _lastHash;
    private int _missed;
    private long _resetFrom;

    /// <summary>Son yazma başarılı mı? Kayıt yazılamıyorsa uygulama korumayı "sınırlı" gösterir.</summary>
    public bool Healthy { get; private set; } = true;

    public AuditLogger(SecurityPaths paths, AuditKeyStore keys, string appVersion)
    {
        _paths = paths;
        _appVersion = appVersion;
        _paths.EnsureCreated();
        _publicKey = keys.LoadPublicKey();
        (_seq, _lastHash) = ReadHead(paths);

        // Yedek zincir başı diskteki zincirden ilerideyse kayıtlar silinip zincir sıfırlanmıştır.
        // Yeni zincir bu olayı kalıcı bir uyarı kaydıyla başlatır; yedek bu yüzden sessizce geri sarılamaz.
        if (new HeadMirror(paths).Read() is { } m && m.Seq > _seq)
            _resetFrom = m.Seq;
    }

    public void Write(AuditEventType type, params (string Key, object? Value)[] data)
    {
        lock (_lock)
        {
            if (_resetFrom > 0 && TryWrite(AuditEventType.ButunlukUyarisi, new (string, object?)[]
                {
                    ("tur", "zincir_sifirlandi"),
                    ("onceki_kayit_sayisi", _resetFrom),
                    ("mesaj", $"Kayıtlar silinip zincir yeniden başlatılmış; önceki zincirde {_resetFrom} kayıt vardı.")
                }))
                _resetFrom = 0;

            if (!TryWrite(type, data))
            {
                _missed++;
                Healthy = false;
                return;
            }

            Healthy = true;
            if (_missed > 0)
            {
                // Yazılamayan olaylar sessizce kaybolmaz: sayıları bir sonraki başarılı yazımda kaydedilir.
                var missed = _missed;
                _missed = 0;
                TryWrite(AuditEventType.KayitYazilamadi, new (string, object?)[] { ("kaybolan_olay_sayisi", missed) });
            }
        }
    }

    private bool TryWrite(AuditEventType type, (string Key, object? Value)[] data)
    {
        try
        {
            {
                var evt = new AuditEvent
                {
                    Seq = _seq + 1,
                    TimestampUtc = DateTime.UtcNow,
                    Type = type,
                    User = Environment.UserName,
                    Machine = Environment.MachineName,
                    AppVersion = _appVersion,
                    Data = data.ToDictionary(d => d.Key, d => Convert.ToString(d.Value, System.Globalization.CultureInfo.InvariantCulture) ?? "")
                };

                var envelope = Encrypt(JsonSerializer.SerializeToUtf8Bytes(evt));
                var line = $"{evt.Seq}|{evt.TimestampUtc:O}|{_lastHash}|{envelope}";
                var hash = Sha256Hex(line);

                var file = Path.Combine(_paths.AuditDir, $"audit-{evt.TimestampUtc:yyyyMM}.log");
                File.AppendAllText(file, line + "\n", Encoding.UTF8);
                File.WriteAllText(_paths.ChainHeadFile, $"{evt.Seq}|{hash}");
                new HeadMirror(_paths).Write(evt.Seq, hash);

                _seq = evt.Seq;
                _lastHash = hash;
                return true;
            }
        }
        catch
        {
            // Kayıt sistemi kullanıcı deneyimini asla bozmamalı.
            return false;
        }
    }

    private string Encrypt(byte[] plain)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(key, 16))
            aes.Encrypt(nonce, plain, cipher, tag);

        var wrapped = _publicKey.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
        CryptographicOperations.ZeroMemory(key);

        var buf = new byte[2 + wrapped.Length + nonce.Length + tag.Length + cipher.Length];
        var o = 0;
        buf[o++] = (byte)(wrapped.Length >> 8);
        buf[o++] = (byte)wrapped.Length;
        wrapped.CopyTo(buf, o); o += wrapped.Length;
        nonce.CopyTo(buf, o); o += nonce.Length;
        tag.CopyTo(buf, o); o += tag.Length;
        cipher.CopyTo(buf, o);
        return Convert.ToBase64String(buf);
    }

    internal static (long Seq, string Hash) ReadHead(SecurityPaths paths)
    {
        try
        {
            if (!File.Exists(paths.ChainHeadFile)) return (0, Genesis);
            var parts = File.ReadAllText(paths.ChainHeadFile).Trim().Split('|');
            return (long.Parse(parts[0]), parts[1]);
        }
        catch
        {
            return (0, Genesis);
        }
    }

    internal static string Sha256Hex(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    internal static string GenesisHash => Genesis;

    public void Dispose() => _publicKey.Dispose();
}

public sealed record AuditVerification(bool Intact, int Count, string Message, long? FirstBrokenSeq);

/// <summary>Yönetici şifresiyle açılan özel anahtar ile kayıtları çözer ve zinciri doğrular.</summary>
public static class AuditReader
{
    public static (List<AuditEvent> Events, AuditVerification Verification) ReadAll(SecurityPaths paths, RSA privateKey)
    {
        var events = new List<AuditEvent>();
        if (!Directory.Exists(paths.AuditDir))
            return (events, new AuditVerification(true, 0, "Henüz kayıt yok.", null));

        var files = Directory.GetFiles(paths.AuditDir, "audit-*.log").OrderBy(f => f, StringComparer.Ordinal).ToList();
        var expectedPrev = AuditLogger.GenesisHash;
        long expectedSeq = 1;
        long? broken = null;
        string? problem = null;
        var lastHash = AuditLogger.GenesisHash;
        long lastSeq = 0;

        foreach (var line in files.SelectMany(File.ReadLines).Where(l => l.Length > 0))
        {
            var parts = line.Split('|');
            if (parts.Length != 4 || !long.TryParse(parts[0], out var seq))
            {
                broken ??= expectedSeq; problem ??= $"{expectedSeq}. kayıt okunamıyor (biçim bozulmuş).";
                continue;
            }

            if (broken is null && seq != expectedSeq)
            {
                broken = expectedSeq;
                problem = seq > expectedSeq + 1
                    ? $"{expectedSeq}–{seq - 1} arası kayıtlar silinmiş."
                    : seq == expectedSeq + 1
                        ? $"{expectedSeq}. kayıt silinmiş."
                        : $"{seq}. kayıt tekrar edilmiş veya sıra bozulmuş (kayıt dosyaları kurcalanmış).";
            }
            if (broken is null && parts[2] != expectedPrev)
            {
                broken = seq;
                problem = $"{seq - 1}. kayıt değiştirilmiş (zincir {seq}. kayıtta kırılıyor).";
            }

            var evt = Decrypt(parts[3], privateKey);
            if (evt is null || evt.Seq != seq)
            {
                broken ??= seq;
                problem ??= $"{seq}. kaydın içeriği değiştirilmiş (şifre doğrulaması başarısız).";
            }
            else
            {
                events.Add(evt);
            }

            expectedPrev = AuditLogger.Sha256Hex(line);
            expectedSeq = seq + 1;
            lastHash = expectedPrev;
            lastSeq = seq;
        }

        var (headSeq, headHash) = AuditLogger.ReadHead(paths);
        if (broken is null && (headSeq != lastSeq || !string.Equals(headHash, lastHash, StringComparison.Ordinal)))
        {
            broken = lastSeq + 1;
            problem = headSeq > lastSeq
                ? $"Son {headSeq - lastSeq} kayıt silinmiş."
                : "Zincir başı kayıtlarla uyuşmuyor.";
        }

        // Kayıt defterindeki yedek zincir başı: kayıt klasörü tamamen silinip yeniden başlatılmışsa yakalar.
        var mirror = new HeadMirror(paths).Read();
        if (broken is null && mirror is { } m && m.Seq > lastSeq)
        {
            broken = lastSeq + 1;
            problem = lastSeq == 0
                ? $"Tüm kayıtlar silinmiş ({m.Seq} kayıt vardı)."
                : $"Kayıtlar silinip yeniden başlatılmış: yedeğe göre {m.Seq} kayıt olmalıydı, {lastSeq} kayıt var.";
        }
        if (broken is null && mirror is { } m2 && m2.Seq == lastSeq && !string.Equals(m2.Hash, lastHash, StringComparison.Ordinal))
        {
            broken = lastSeq;
            problem = "Kayıtlar yedek zincir başıyla uyuşmuyor; kayıt dosyaları değiştirilmiş.";
        }

        // Zincir sıfırlama uyarısı kayıtlarda kalıcıdır.
        var reset = events.FirstOrDefault(e => e.Type == AuditEventType.ButunlukUyarisi && e.Data.GetValueOrDefault("tur") == "zincir_sifirlandi");
        if (broken is null && reset is not null)
        {
            broken = reset.Seq;
            problem = reset.Data.GetValueOrDefault("mesaj") ?? "Kayıtlar silinip zincir yeniden başlatılmış.";
        }

        // Zincir her zaman bir kurulum kaydıyla başlar; başlamıyorsa eski kayıtlar silinmiştir.
        var first = events.FirstOrDefault(e => e.Seq == 1);
        if (broken is null && events.Count > 0 && first?.Type != AuditEventType.KurulumTamamlandi)
        {
            broken = 1;
            problem = "Kayıt zinciri kurulum kaydıyla başlamıyor; önceki kayıtlar silinmiş olabilir.";
        }

        var verification = broken is null
            ? new AuditVerification(true, events.Count, $"Kayıt zinciri sağlam. {events.Count} kayıt doğrulandı.", null)
            : new AuditVerification(false, events.Count, "UYARI: " + problem, broken);

        events.Reverse(); // en yeni en üstte
        return (events, verification);
    }

    private static AuditEvent? Decrypt(string envelope, RSA privateKey)
    {
        try
        {
            var buf = Convert.FromBase64String(envelope);
            var o = 0;
            var wrappedLen = (buf[o] << 8) | buf[o + 1]; o += 2;
            var wrapped = buf.AsSpan(o, wrappedLen); o += wrappedLen;
            var nonce = buf.AsSpan(o, 12); o += 12;
            var tag = buf.AsSpan(o, 16); o += 16;
            var cipher = buf.AsSpan(o);

            var key = privateKey.Decrypt(wrapped.ToArray(), RSAEncryptionPadding.OaepSHA256);
            var plain = new byte[cipher.Length];
            using (var aes = new AesGcm(key, 16))
                aes.Decrypt(nonce, cipher, tag, plain);
            CryptographicOperations.ZeroMemory(key);
            return JsonSerializer.Deserialize<AuditEvent>(plain);
        }
        catch
        {
            return null;
        }
    }
}
