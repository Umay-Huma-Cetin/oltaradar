using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OltaRadar.Security;

/// <summary>Dışarıdan gelen her veriyi işlemeden önce sınırlar ve temizler.</summary>
public static class InputGuard
{
    public const int MaxUrlLength = 2048;
    public const int MaxBatchSize = 10_000;
    public const long MaxFileBytes = 20 * 1024 * 1024;

    /// <summary>Görünmez kontrol karakterlerini ve yön değiştirme karakterlerini temizler; aşırı uzun girdiyi reddeder.</summary>
    public static bool TryClean(string? input, out string cleaned, out string? reason)
    {
        cleaned = "";
        reason = null;
        if (string.IsNullOrWhiteSpace(input)) { reason = "boş"; return false; }

        var sb = new StringBuilder(input.Length);
        foreach (var c in input.Trim())
        {
            // Sağdan sola yazım (U+202E gibi) bağlantıyı ekranda farklı göstermek için kullanılır.
            if (char.IsControl(c) || c is '​' or '‌' or '‍' or '﻿' || (c >= '‪' && c <= '‮') || (c >= '⁦' && c <= '⁩'))
                continue;
            sb.Append(c);
        }

        cleaned = sb.ToString();
        if (cleaned.Length == 0) { reason = "boş"; return false; }
        if (cleaned.Length > MaxUrlLength) { reason = $"{MaxUrlLength} karakterden uzun"; cleaned = ""; return false; }
        return true;
    }

    /// <summary>Excel'de formül olarak çalıştırılabilecek hücreleri (=, +, -, @ ile başlayan) etkisiz hale getirir.</summary>
    public static string CsvCell(string? value)
    {
        var s = value ?? "";
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            s = "'" + s;
        return s.Contains(',') || s.Contains('"') || s.Contains('\n') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    public static string Sha256File(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    /// <summary>Kayıtlarda bağlantının kendisi yerine kısa özetini de göstermek için.</summary>
    public static string ShortHash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..12];
}
