using System.Text.RegularExpressions;

namespace OltaRadar.Core;

/// <summary>
/// KVKK veri minimizasyonu: oltalama bağlantıları çoğu zaman kurbanın kişisel verisini taşır
/// (ör. ...?tc=12345678901&amp;tel=05xx...). Bu veriler kayda, rapora veya paylaşıma geçmeden maskelenir.
/// Alan adı ve yol korunur; analiz ve engelleme için gereken bilgi kaybolmaz.
/// </summary>
public static partial class PersonalData
{
    [GeneratedRegex(@"[A-Za-z0-9._%+\-]+(@|%40)[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Email();

    // 13-19 haneli kart numarası (boşluk veya tire ile ayrılmış olabilir)
    [GeneratedRegex(@"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Card();

    // TC kimlik numarası: 11 hane, 0 ile başlamaz
    [GeneratedRegex(@"(?<!\d)[1-9]\d{10}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Tckn();

    // Türkiye cep telefonu: 05xx..., 5xx..., +905xx..., 905xx...
    [GeneratedRegex(@"(?<!\d)(?:\+?90|0)?5\d{2}[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}(?!\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Phone();

    // IBAN: TR ile başlayan 26 karakter
    [GeneratedRegex(@"TR\d{2}[ ]?(?:\d{4}[ ]?){5}\d{2}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Iban();

    /// <summary>Kişisel veri olabilecek parçaları maskeler. Yalnızca yol ve sorgu kısmına uygulanır; alan adına dokunulmaz.</summary>
    public static string Redact(string url)
    {
        if (string.IsNullOrEmpty(url)) return url;
        var start = url.IndexOf("://", StringComparison.Ordinal);
        start = start < 0 ? 0 : start + 3;
        var cut = url.IndexOfAny(new[] { '/', '?', '#' }, start);

        // Alan adından önceki kullanıcı bilgisi (kullanici@site) de kişisel veridir
        var authority = cut < 0 ? url[start..] : url[start..cut];
        var at = authority.LastIndexOf('@');
        var head = url[..start] + (at >= 0 ? "[KULLANICI]@" + authority[(at + 1)..] : authority);
        if (cut < 0) return head;

        var tail = url[cut..];
        tail = Email().Replace(tail, "[E-POSTA]");
        tail = Iban().Replace(tail, "[IBAN]");
        tail = Card().Replace(tail, m => m.Value.Count(char.IsDigit) >= 13 ? "[KART]" : m.Value);
        tail = Tckn().Replace(tail, m => IsValidTckn(m.Value) ? "[TCKN]" : m.Value);
        tail = Phone().Replace(tail, "[TELEFON]");
        return head + tail;
    }

    public static bool Contains(string url) => Redact(url) != url;

    /// <summary>TC kimlik numarasının resmi doğrulama algoritması (yanlış alarmı azaltır).</summary>
    public static bool IsValidTckn(string s)
    {
        if (s.Length != 11 || s[0] == '0' || !s.All(char.IsDigit)) return false;
        var d = s.Select(c => c - '0').ToArray();
        var odd = d[0] + d[2] + d[4] + d[6] + d[8];
        var even = d[1] + d[3] + d[5] + d[7];
        var d10 = ((odd * 7 - even) % 10 + 10) % 10;
        var d11 = (d.Take(10).Sum()) % 10;
        return d[9] == d10 && d[10] == d11;
    }
}
