using System.Globalization;
using System.Text;

namespace OltaRadar.Core;

/// <summary>
/// Homograf (benzer harf) saldırılarına karşı: Kiril ve Yunan alfabesindeki Latin harflere benzeyen karakterler
/// ("zіraat" içindeki Kiril і gibi) Latin karşılıklarına çevrilerek alan adının "iskeleti" çıkarılır.
/// Punycode (xn--) biçimindeki adresler önce Unicode'a çözülür.
/// </summary>
public static class Homoglyph
{
    private static readonly Dictionary<char, char> Map = new()
    {
        // Kiril
        ['а'] = 'a', ['е'] = 'e', ['о'] = 'o', ['р'] = 'p', ['с'] = 'c', ['у'] = 'y', ['х'] = 'x', ['і'] = 'i', ['ј'] = 'j',
        ['ѕ'] = 's', ['һ'] = 'h', ['ԁ'] = 'd', ['ӏ'] = 'l', ['ԛ'] = 'q', ['ԝ'] = 'w', ['ь'] = 'b', ['т'] = 't', ['к'] = 'k',
        ['м'] = 'm', ['н'] = 'h', ['в'] = 'b', ['г'] = 'r', ['п'] = 'n',
        // Yunan
        ['α'] = 'a', ['ο'] = 'o', ['ρ'] = 'p', ['ν'] = 'v', ['τ'] = 't', ['ι'] = 'i', ['κ'] = 'k', ['χ'] = 'x', ['υ'] = 'u', ['ε'] = 'e',
        // Türkçe ve Latin genişletilmiş harfler: alan adlarında taklit için kullanılır
        ['ı'] = 'i', ['ş'] = 's', ['ğ'] = 'g', ['ü'] = 'u', ['ö'] = 'o', ['ç'] = 'c', ['â'] = 'a', ['î'] = 'i', ['û'] = 'u',
        ['á'] = 'a', ['à'] = 'a', ['é'] = 'e', ['è'] = 'e', ['í'] = 'i', ['ó'] = 'o', ['ò'] = 'o', ['ú'] = 'u', ['ñ'] = 'n',
        ['ɡ'] = 'g', ['ɑ'] = 'a', ['ⅼ'] = 'l', ['ℓ'] = 'l'
    };

    private static readonly IdnMapping Idn = new();

    /// <summary>Punycode'u çözer; çözülemezse olduğu gibi döner.</summary>
    public static string ToUnicode(string host)
    {
        try { return Idn.GetUnicode(host); }
        catch { return host; }
    }

    /// <summary>Alan adının Latin iskeleti. Değişiklik yoksa girdinin aynısı döner.</summary>
    public static string Skeleton(string host)
    {
        var unicode = ToUnicode(host).ToLowerInvariant();
        var sb = new StringBuilder(unicode.Length);
        foreach (var c in unicode.Normalize(NormalizationForm.FormC))
            sb.Append(Map.TryGetValue(c, out var latin) ? latin : c);
        return sb.ToString();
    }

    /// <summary>Alan adında Latin harfleriyle birlikte başka alfabeden harf var mı?</summary>
    public static bool IsMixedScript(string host)
    {
        var unicode = ToUnicode(host);
        var latin = unicode.Any(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z');
        var other = unicode.Any(c => c > 127 && char.IsLetter(c) && !"ıışğüöçâîûİŞĞÜÖÇ".Contains(c));
        return latin && other || (other && Map.Keys.Any(unicode.Contains));
    }
}
