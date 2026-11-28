namespace OltaRadar.Core;

/// <summary>
/// Risk değerlendirmesindeki tahmin dili. Bir değerlendirme iki ayrı soruyu yanıtlar:
///
///  1) Olasılık: Bu bağlantının oltalama olma ihtimali ne? Çıplak yüzde yerine standart ifadeler kullanılır;
///     her ifadenin karşılık geldiği aralık sabittir, böylece "muhtemel" herkes için aynı anlama gelir.
///     (Uluslararası risk değerlendirme uygulamalarındaki olasılık ölçeğinden uyarlanmıştır.)
///
///  2) Güven düzeyi: Bu yargıya ne kadar güveniyoruz? Bu, olasılıktan bağımsızdır ve kanıtın niteliğine dayanır:
///     birbirinden bağımsız kaynakların (model ve kural motoru) aynı sonuca varıp varmadığına ve kesin bir
///     gösterge (resmi alan adı, kurum taklidi) bulunup bulunmadığına bakılır.
/// </summary>
public static class Assessment
{
    public sealed record Likelihood(string Term, string Range, int Order);

    private static readonly (double Min, Likelihood L)[] Scale =
    {
        (0.95, new("Neredeyse kesin", "%95–100", 6)),
        (0.80, new("Kuvvetle muhtemel", "%80–95", 5)),
        (0.55, new("Muhtemel", "%55–80", 4)),
        (0.45, new("Eşit ihtimalli", "%45–55", 3)),
        (0.20, new("Muhtemel değil", "%20–45", 2)),
        (0.05, new("Kuvvetle muhtemel değil", "%5–20", 1)),
        (0.00, new("Neredeyse imkânsız", "%0–5", 0)),
    };

    public static Likelihood LikelihoodOf(double score) =>
        Scale.First(s => score >= s.Min).L;

    public enum Confidence { Dusuk, Orta, Yuksek }

    public static Confidence ConfidenceOf(AnalysisResult r)
    {
        if (r.OnThreatList) return Confidence.Yuksek;
        if (r.Conflict) return Confidence.Dusuk;
        // Kesin göstergeler: resmi alan adı ya da herhangi bir kurum taklidi
        var decisive = r.Brand.Kind == BrandMatchKind.Official || r.Brand.IsSuspicious;
        if (r.ModelScore is null) return decisive ? Confidence.Orta : Confidence.Dusuk;
        var agree = Math.Abs(r.ModelScore.Value - r.RuleScore) < 0.25;
        return agree || decisive ? Confidence.Yuksek : Confidence.Orta;
    }

    public static string ConfidenceText(Confidence c) => c switch
    {
        Confidence.Yuksek => "Yüksek",
        Confidence.Orta => "Orta",
        _ => "Düşük"
    };

    /// <summary>Örnek: "Kuvvetle muhtemel oltalama (%80–95) · Güven: Yüksek"</summary>
    public static string Statement(AnalysisResult r)
    {
        if (r.OnThreatList) return "Kayıtlı zararlı bağlantı (USOM) · Güven: Yüksek";
        var l = LikelihoodOf(r.FinalScore);
        return $"{l.Term} oltalama ({l.Range}) · Güven: {ConfidenceText(ConfidenceOf(r))}";
    }
}

/// <summary>
/// Zararsızlaştırma (defanging): raporlardaki tehlikeli bağlantılar tıklanamaz ve kopyalanınca çalışmaz hale getirilir.
/// Güvenlik ekiplerinin ortak uygulamasıdır: http → hxxp, nokta → [.]
/// </summary>
public static class Defang
{
    public static string Url(string url)
    {
        var s = url.Trim();
        s = s.Replace("https://", "hxxps://", StringComparison.OrdinalIgnoreCase)
             .Replace("http://", "hxxp://", StringComparison.OrdinalIgnoreCase)
             .Replace("ftp://", "fxp://", StringComparison.OrdinalIgnoreCase);
        var start = s.IndexOf("://", StringComparison.Ordinal);
        start = start < 0 ? 0 : start + 3;
        var end = s.IndexOfAny(new[] { '/', '?', '#' }, start);
        if (end < 0) end = s.Length;
        var host = s[start..end].Replace(".", "[.]");
        return s[..start] + host + s[end..];
    }

    public static string Domain(string domain) => domain.Replace(".", "[.]");
}
