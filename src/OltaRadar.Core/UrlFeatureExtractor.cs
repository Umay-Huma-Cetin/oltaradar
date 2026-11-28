using System.Text.RegularExpressions;

namespace OltaRadar.Core;

/// <summary>
/// Bir bağlantıdan, sayfayı ziyaret etmeden hesaplanabilen sözcüksel (lexical) özellikleri çıkarır.
/// Eğitimde ve analizde aynı sınıf kullanılır; böylece model ile uygulama arasında özellik uyuşmazlığı olmaz.
/// </summary>
public static class UrlFeatureExtractor
{
    // Özellik düzeni:
    //   0–37   temel özellikler (adres yapısı, kurum taklidi, ana ad istatistikleri)
    //   TLD    bilinen 41 uzantı için 0/1 göstergeler
    //   Harf   ana addaki 26 harfin oranı
    //   İkili  ana addaki harf ikililerinin (bigram) 128 kutulu parmak izi
    //   Üçlü   ana addaki harf üçlülerinin (trigram) 128 kutulu parmak izi
    //   Alt    alt alan adı yapısı (6 özellik)
    public const int BaseFeatureCount = 38;
    public const int TldStart = BaseFeatureCount;
    public const int LetterStart = TldStart + 41;
    public const int BigramStart = LetterStart + 26;
    public const int BigramBins = 128;
    public const int TrigramStart = BigramStart + BigramBins;
    public const int TrigramBins = 128;
    public const int SubStart = TrigramStart + TrigramBins;
    public const int FeatureCount = SubStart + 6; // 367

    /// <summary>
    /// Veri setinde en sık görülen 40 üst düzey alan adı (etiketten bağımsız sayılmıştır) ve Türkiye için "tr".
    /// Her biri ayrı bir 0/1 özelliğe dönüşür; model uzantıların itibarını kendisi öğrenir.
    /// </summary>
    public static readonly string[] KnownTlds =
    {
        "com", "org", "net", "app", "uk", "co", "io", "de", "ru", "au", "dev", "top", "jp", "it", "edu", "fr", "br", "nl", "ca", "info",
        "site", "xyz", "link", "in", "pl", "gov", "cf", "ga", "us", "me", "ml", "cn", "eu", "id", "es", "se", "be", "nz", "cz", "ch", "tr"
    };

    public static readonly string[] FeatureNames = new[]
    {
        "URL uzunluğu", "Alan adı uzunluğu", "Yol uzunluğu", "Sorgu uzunluğu",
        "Alan adındaki nokta sayısı", "Alt alan adı sayısı", "Alan adındaki tire sayısı", "Alan adındaki rakam sayısı",
        "Alan adındaki rakam oranı", "Özel karakter sayısı", "@ işareti", "Yolda çift eğik çizgi",
        "IP adresi kullanımı", "HTTPS", "Punycode / Unicode alan adı", "Standart dışı port",
        "Yol derinliği", "Sorgu parametresi sayısı", "Yüzde kodlama sayısı", "Alan adı entropisi",
        "URL entropisi", "Şüpheli kelime sayısı", "Alan adında kurum taklidi", "Yol/alt alanda kurum adı",
        "Kurum adına benzeyen yazım", "Kısaltma servisi", "Riskli uzantı (TLD)", "TLD uzunluğu",
        "Alan adındaki en uzun parça", "Alan adındaki harf oranı", "Çalıştırılabilir dosya uzantısı", "İç içe bağlantı",
        "Ana ad uzunluğu", "Ana adda sesli harf oranı", "Ana adda en uzun sessiz harf dizisi", "Ana adda karakter çeşitliliği",
        "Ana adda rakam sayısı", "Ana adda tire sayısı"
    }.Concat(KnownTlds.Select(t => $"Uzantı: .{t}"))
     .Concat(Enumerable.Range(0, 26).Select(i => $"Harf oranı: {(char)('a' + i)}"))
     .Concat(Enumerable.Range(0, BigramBins).Select(i => $"Harf ikilisi #{i + 1}"))
     .Concat(Enumerable.Range(0, TrigramBins).Select(i => $"Harf üçlüsü #{i + 1}"))
     .Concat(new[] { "Alt alan adı uzunluğu", "Alt alan adında rakam", "Alan adı parça sayısı", "En uzun parça", "İkinci düzey uzantı (com.tr vb.)", "Rakam içeren parça sayısı" })
     .ToArray();

    /// <summary>
    /// Modelin kullandığı özellikler: yalnızca alan adından hesaplananlar.
    /// PhiUSIIL'de iki sızıntı vardır ve ikisi de modelden bilinçli olarak uzak tutulur:
    ///  1) Meşru bağlantıların tamamı yolu ve sorgusu olmayan HTTPS ana sayfalardır. Yol, sorgu ve HTTPS özellikleri
    ///     modele verilirse model "yolu olan her bağlantı oltalamadır" diye öğrenir. Bu özellikler yalnızca kural motorundadır.
    ///  2) Meşru bağlantıların tamamı "www." ile başlar (oltalamada %41). Bu yüzden tüm alan adı özellikleri
    ///     baştaki "www." atılarak hesaplanır; aksi halde alt alan adı sayısı gibi özellikler bu yapıntıyı taşır.
    /// </summary>
    public static readonly int[] ModelFeatureIndices =
        new[] { 1, 4, 5, 6, 7, 8, 12, 14, 15, 19, 22, 24, 25, 26, 27, 28, 29, 32, 33, 34, 35, 36, 37 }
            .Concat(Enumerable.Range(TldStart, FeatureCount - TldStart))
            .ToArray();

    /// <summary>Kural motoruna özel özellikleri sıfırlayarak modele girecek vektörü üretir. Eğitimde ve analizde aynıdır.</summary>
    public static float[] ForModel(float[] features)
    {
        var masked = new float[FeatureCount];
        foreach (var i in ModelFeatureIndices) masked[i] = features[i];
        return masked;
    }

    private static readonly Regex TokenSplitter = new(@"[^a-z0-9]+", RegexOptions.Compiled);
    private static readonly string[] DangerousExtensions = { ".exe", ".apk", ".scr", ".bat", ".cmd", ".msi", ".js", ".vbs", ".zip", ".rar", ".iso" };

    public static float[] Extract(ParsedUrl url) => Extract(url, out _);

    public static float[] Extract(ParsedUrl url, out BrandMatch brand)
    {
        var f = new float[FeatureCount];
        brand = BrandMatch.None;
        if (!url.IsValid) return f;

        var full = url.Original.ToLowerInvariant();
        // "www." veri setinde sızıntıdır ve gerçek dünyada da ayırt edici değildir; alan adı özelliklerinden çıkarılır.
        var host = StripWww(url.Host);
        var subdomain = StripWww(url.Subdomain);
        if (subdomain == "www") subdomain = "";
        var pathAndQuery = (url.Path + "?" + url.Query).ToLowerInvariant();

        f[0] = full.Length;
        f[1] = host.Length;
        f[2] = url.Path.Length;
        f[3] = url.Query.Length;
        f[4] = host.Count(c => c == '.');
        f[5] = subdomain.Length == 0 ? 0 : subdomain.Split('.').Length;
        f[6] = host.Count(c => c == '-');
        var hostDigits = url.IsIpAddress ? 0 : host.Count(char.IsDigit);
        f[7] = hostDigits;
        f[8] = host.Length == 0 ? 0 : (float)hostDigits / host.Length;
        f[9] = full.Count(c => !char.IsLetterOrDigit(c) && c is not '.' and not '/' and not ':');
        f[10] = full.Contains('@') ? 1 : 0;
        var afterScheme = full.Contains("://") ? full[(full.IndexOf("://", StringComparison.Ordinal) + 3)..] : full;
        f[11] = afterScheme.Contains("//") ? 1 : 0;
        f[12] = url.IsIpAddress ? 1 : 0;
        f[13] = url.Scheme == "https" ? 1 : 0;
        f[14] = full.Contains("xn--") || host.Any(c => c > 127) ? 1 : 0;
        f[15] = url.HasExplicitPort && url.Port is not 80 and not 443 ? 1 : 0;
        f[16] = url.Path.Split('/', StringSplitOptions.RemoveEmptyEntries).Length;
        f[17] = url.Query.Length == 0 ? 0 : url.Query.Split('&', StringSplitOptions.RemoveEmptyEntries).Length;
        f[18] = Regex.Matches(full, "%[0-9a-f]{2}").Count;
        f[19] = Entropy(host);
        f[20] = Entropy(full);
        f[21] = BrandCatalog.SuspiciousKeywords.Count(k => full.Contains(k, StringComparison.Ordinal));

        brand = FindBrand(url);
        f[22] = brand.Kind == BrandMatchKind.HostImpersonation ? 1 : 0;
        f[23] = brand.Kind == BrandMatchKind.PathOrSubdomain ? 1 : 0;
        f[24] = brand.Kind is BrandMatchKind.Lookalike or BrandMatchKind.Homograph ? 1 : 0;

        f[25] = BrandCatalog.Shorteners.Contains(url.RegisteredDomain) ? 1 : 0;
        f[26] = BrandCatalog.RiskyTlds.Contains(url.Tld) ? 1 : 0;
        f[27] = url.Tld.Length;
        f[28] = TokenSplitter.Split(host).DefaultIfEmpty("").Max(t => t.Length);
        f[29] = host.Length == 0 ? 0 : (float)host.Count(char.IsLetter) / host.Length;
        f[30] = DangerousExtensions.Any(e => url.Path.EndsWith(e, StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
        f[31] = pathAndQuery.Contains("http://") || pathAndQuery.Contains("https://") || pathAndQuery.Contains("http%3a") ? 1 : 0;

        // Ana ad: kayıtlı alan adının uzantısız kısmı (ziraat-giris.com → "ziraat-giris")
        var main = url.IsIpAddress ? "" : url.RegisteredDomain.Split('.')[0];
        var letters = main.Where(char.IsLetter).ToArray();
        f[32] = main.Length;
        f[33] = letters.Length == 0 ? 0 : (float)letters.Count(IsVowel) / letters.Length;
        f[34] = LongestConsonantRun(main);
        f[35] = main.Length == 0 ? 0 : (float)main.Distinct().Count() / main.Length;
        f[36] = main.Count(char.IsDigit);
        f[37] = main.Count(c => c == '-');

        var tldIndex = Array.IndexOf(KnownTlds, url.Tld);
        if (tldIndex >= 0 && !url.IsIpAddress) f[TldStart + tldIndex] = 1;

        // Harf dağılımı ve harf ikilileri/üçlüleri: rastgele üretilmiş adlar ("xkqjzv") ile
        // doğal adların, taklit adların ("guvenli-giris-dogrula") dağılımları birbirinden farklıdır.
        if (main.Length > 0)
        {
            foreach (var c in main)
                if (c is >= 'a' and <= 'z') f[LetterStart + (c - 'a')] += 1f / main.Length;

            var s = "^" + main + "$";
            for (var i = 0; i < s.Length - 1; i++)
                f[BigramStart + (int)(Fnv1a(s.AsSpan(i, 2)) % BigramBins)] += 1f / (s.Length - 1);
            for (var i = 0; i < s.Length - 2; i++)
                f[TrigramStart + (int)(Fnv1a(s.AsSpan(i, 3)) % TrigramBins)] += 1f / Math.Max(1, s.Length - 2);
        }

        // Alt alan adı yapısı ("www." hariç)
        if (!url.IsIpAddress)
        {
            var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
            f[SubStart] = subdomain.Length;
            f[SubStart + 1] = subdomain.Count(char.IsDigit);
            f[SubStart + 2] = labels.Length;
            f[SubStart + 3] = labels.Length == 0 ? 0 : labels.Max(l => l.Length);
            f[SubStart + 4] = url.RegisteredDomain.Count(c => c == '.') >= 2 ? 1 : 0;
            f[SubStart + 5] = labels.Count(l => l.Any(char.IsDigit));
        }

        return f;
    }

    private static string StripWww(string host) =>
        host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;

    private static bool IsVowel(char c) => "aeıioöuüAEIİOÖUÜ".Contains(c);

    private static int LongestConsonantRun(string s)
    {
        int run = 0, max = 0;
        foreach (var c in s)
        {
            if (char.IsLetter(c) && !IsVowel(c)) max = Math.Max(max, ++run);
            else run = 0;
        }
        return max;
    }

    /// <summary>FNV-1a: platformdan bağımsız, her çalıştırmada aynı sonucu veren basit özet.</summary>
    private static uint Fnv1a(ReadOnlySpan<char> s)
    {
        var h = 2166136261u;
        foreach (var c in s) h = (h ^ c) * 16777619u;
        return h;
    }

    /// <summary>
    /// Kurum taklidini üç düzeyde arar:
    /// 1) Kurum adı kayıtlı alan adında ama alan adı resmi değil (ör. ziraat-giris.com)
    /// 2) Kurum adı yalnızca alt alan adında veya yolda (ör. login.ornek.xyz/ziraat)
    /// 3) Kurum adına tek-iki harf farkla benzeyen yazım (ör. garanfi, z1raat)
    /// </summary>
    public static BrandMatch FindBrand(ParsedUrl url)
    {
        if (!url.IsValid) return BrandMatch.None;

        foreach (var b in BrandCatalog.Brands)
            if (b.OfficialDomains.Any(d => url.Host == d || url.Host.EndsWith("." + d, StringComparison.Ordinal)))
                return new BrandMatch(b, BrandMatchKind.Official);

        var registeredLabel0 = url.IsIpAddress ? "" : url.RegisteredDomain.Split('.')[0];
        // Kurum adı birebir ve ulusal uzantıyla (akbank.com.tr, google.com.pk, vodafone.ie): bu adresleri çoğunlukla
        // kurumun kendisi savunma amaçlı alır. Riskli uzantılar (akbank.xyz) bu istisnadan yararlanamaz.
        var nationalTld = url.Tld.Length == 2 && !BrandCatalog.RiskyTlds.Contains(url.Tld);
        foreach (var b in BrandCatalog.Brands)
            if (nationalTld && b.Tokens.Any(t => t == registeredLabel0)
                && b.OfficialDomains.Any(d => d.Split('.')[0] == registeredLabel0))
                return new BrandMatch(b, BrandMatchKind.NationalVariant);

        // Resmi adresin alt alan adı veya yol olarak kullanılması: www.turkiye.gov.tr.giris-yap.site, ornek.com/turkiye.gov.tr/
        // Kullanıcı adresin başında tanıdık adı görür; asıl alan adı sondadır.
        var plainHost = url.IsIpAddress ? url.Host : Homoglyph.Skeleton(url.Host);
        var lowerPath = (url.Path + "?" + url.Query).ToLowerInvariant();
        foreach (var b in BrandCatalog.Brands)
            foreach (var d in b.OfficialDomains)
                if (plainHost.Contains(d + ".", StringComparison.Ordinal) || plainHost.Contains(d + "-", StringComparison.Ordinal)
                    || plainHost.StartsWith(d.Replace('.', '-'), StringComparison.Ordinal) || lowerPath.Contains(d, StringComparison.Ordinal))
                {
                    if (plainHost != url.Host) return new BrandMatch(b, BrandMatchKind.Homograph);
                    var inSubOrPath = Homoglyph.Skeleton(url.Subdomain).Contains(d, StringComparison.Ordinal) || lowerPath.Contains(d, StringComparison.Ordinal);
                    return new BrandMatch(b, inSubOrPath ? BrandMatchKind.PathOrSubdomain : BrandMatchKind.HostImpersonation);
                }

        // Homograf: başka alfabeden benzer harflerle yazılmış alan adı Latin iskeletine çevrilir.
        // İskelet bir kurumun resmi adresine ya da adına denk geliyorsa bu en tehlikeli taklit türüdür.
        if (!url.IsIpAddress && (url.Host.Contains("xn--") || url.Host.Any(c => c > 127)))
        {
            var skeleton = Homoglyph.Skeleton(url.Host);
            if (skeleton != url.Host)
            {
                var skeletonTokens = TokenSplitter.Split(skeleton).Where(t => t.Length > 0).ToArray();
                // Yalnızca Türkçe harf farkı ve .tr uzantısı (şekerbank.com.tr): kurumun kendi Türkçe karakterli adresi olabilir.
                var unicodeHost = Homoglyph.ToUnicode(url.Host);
                var onlyTurkishLetters = unicodeHost.Where(c => c > 127).All(c => "ıışğüöçİŞĞÜÖÇ".Contains(c));
                foreach (var b in BrandCatalog.Brands)
                {
                    var exactOfficial = b.OfficialDomains.Any(d => skeleton == d || skeleton.EndsWith("." + d, StringComparison.Ordinal));
                    if (exactOfficial && onlyTurkishLetters && url.Tld == "tr")
                        return new BrandMatch(b, BrandMatchKind.NationalVariant);
                    if (exactOfficial || b.Tokens.Any(t => ContainsToken(skeleton, skeletonTokens, t)))
                        return new BrandMatch(b, BrandMatchKind.Homograph);
                }
            }
        }

        var registeredLabel = url.IsIpAddress ? "" : url.RegisteredDomain.Split('.')[0];
        var registeredTokens = TokenSplitter.Split(registeredLabel).Where(t => t.Length > 0).ToArray();
        var subTokens = TokenSplitter.Split(url.Subdomain).Where(t => t.Length > 0).ToArray();
        var pathTokens = TokenSplitter.Split((url.Path + " " + url.Query).ToLowerInvariant()).Where(t => t.Length > 0).ToArray();

        foreach (var b in BrandCatalog.Brands)
            if (b.Tokens.Any(t => ContainsToken(registeredLabel, registeredTokens, t)))
                return new BrandMatch(b, BrandMatchKind.HostImpersonation);

        foreach (var b in BrandCatalog.Brands)
            if (b.Tokens.Any(t => ContainsToken(url.Subdomain, subTokens, t) || ContainsToken(null, pathTokens, t)))
                return new BrandMatch(b, BrandMatchKind.PathOrSubdomain);

        // Benzer yazım yalnızca 5+ harfli kurum adlarında aranır; kısa adlarda yanlış alarm çok olur.
        var candidates = registeredTokens.Concat(subTokens).Where(t => t.Length >= 5).ToArray();
        foreach (var b in BrandCatalog.Brands)
            foreach (var t in b.Tokens.Where(t => t.Length >= 5 && !t.Contains('-')))
                foreach (var c in candidates)
                {
                    var normalized = DeLeet(c);
                    if (normalized == t || (Math.Abs(c.Length - t.Length) <= 1 && Levenshtein(c, t) == 1))
                        return new BrandMatch(b, BrandMatchKind.Lookalike);
                    // Bitişik yazılmış taklit: "akbnkkampanya" içindeki "akbnk" → akbank (tek harf eksik/fazla/farklı).
                    // Yanlış alarmı azaltmak için yalnızca 6+ harfli kurum adlarında ve parçanın başında aranır.
                    if (t.Length >= 6 && c.Length > t.Length + 1)
                        foreach (var len in new[] { t.Length - 1, t.Length, t.Length + 1 })
                            if (len <= c.Length && Levenshtein(DeLeet(c[..len]), t) == 1)
                                return new BrandMatch(b, BrandMatchKind.Lookalike);
                }

        return BrandMatch.None;
    }

    private static bool ContainsToken(string? whole, string[] tokens, string brandToken)
    {
        // Kısa kurum adları (ptt, sgk, gib) yalnızca tam parça olarak eşleşir; uzunlar parça içinde de aranır.
        if (brandToken.Length <= 4 || brandToken.Contains('-'))
            return tokens.Contains(brandToken) || (whole is not null && brandToken.Contains('-') && whole.Contains(brandToken));
        return tokens.Any(t => t.Contains(brandToken, StringComparison.Ordinal));
    }

    private static string DeLeet(string s) => s
        .Replace('0', 'o').Replace('1', 'i').Replace('3', 'e').Replace('4', 'a').Replace('5', 's').Replace('7', 't');

    private static int Levenshtein(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (var i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (var j = 0; j <= b.Length; j++) d[0, j] = j;
        for (var i = 1; i <= a.Length; i++)
            for (var j = 1; j <= b.Length; j++)
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
        return d[a.Length, b.Length];
    }

    private static float Entropy(string s)
    {
        if (s.Length == 0) return 0;
        double h = 0;
        foreach (var g in s.GroupBy(c => c))
        {
            var p = (double)g.Count() / s.Length;
            h -= p * Math.Log2(p);
        }
        return (float)h;
    }
}

public enum BrandMatchKind { None, Official, HostImpersonation, PathOrSubdomain, Lookalike, Homograph, NationalVariant }

public sealed record BrandMatch(BrandCatalog.Brand? Brand, BrandMatchKind Kind)
{
    public static readonly BrandMatch None = new(null, BrandMatchKind.None);
    public bool IsSuspicious => Kind is BrandMatchKind.HostImpersonation or BrandMatchKind.PathOrSubdomain or BrandMatchKind.Lookalike or BrandMatchKind.Homograph;
}
