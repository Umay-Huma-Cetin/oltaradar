namespace OltaRadar.Core;

public enum Oncelik { Temiz = 0, Izle = 1, Orta = 2, Yuksek = 3, Kritik = 4 }

/// <summary>Modelin olasılık tahminini dışarıdan veren arayüz. ML.NET bağımlılığı Core'a taşınmaz.</summary>
public interface IPhishingScorer
{
    float PredictProbability(float[] features);
}

public sealed record AnalysisResult(
    ParsedUrl Url,
    double FinalScore,
    double? ModelScore,
    double RuleScore,
    Oncelik Priority,
    double PriorityScore,
    BrandMatch Brand,
    IReadOnlyList<Indicator> Indicators,
    bool Conflict,
    string Recommendation,
    string? ThreatListMatch = null)
{
    /// <summary>Adres ulusal zararlı bağlantı listesinde (USOM) kayıtlı mı?</summary>
    public bool OnThreatList => ThreatListMatch is not null;

    public string PriorityText => Priority switch
    {
        Oncelik.Kritik => "KRİTİK",
        Oncelik.Yuksek => "YÜKSEK",
        Oncelik.Orta => "ORTA",
        Oncelik.Izle => "İZLE",
        _ => "TEMİZ"
    };

    public string TargetText => Brand.Brand is null
        ? "-"
        : Brand.Kind == BrandMatchKind.Official ? Brand.Brand.Name + " (resmi)" : Brand.Brand.Name;

    public string TopReason => OnThreatList ? "USOM zararlı bağlantı listesinde"
        : Brand.Kind == BrandMatchKind.Official
        ? "Resmi alan adı"
        : Indicators.FirstOrDefault(i => i.Weight > 0 && i.Severity > Severity.Bilgi)?.Title ?? "Belirgin bir gösterge yok";
}

/// <summary>
/// Karar destek katmanı. Analistin zamanı sınırlı olduğu için yalnızca "oltalama mı" sorusunu değil,
/// "önce hangisine bakmalıyım" sorusunu da yanıtlar: olasılık × etki = öncelik.
/// </summary>
public sealed class TriageEngine
{
    private readonly IPhishingScorer? _scorer;
    private readonly IThreatList? _threatList;

    /// <summary>Analistin belirlediği alarm eşiği. Düşük eşik = daha az kaçırma, daha çok yanlış alarm.</summary>
    public double Threshold { get; set; } = 0.5;

    public bool HasModel => _scorer is not null;

    public bool HasThreatList => _threatList is not null;

    public TriageEngine(IPhishingScorer? scorer = null, IThreatList? threatList = null)
    {
        _scorer = scorer;
        _threatList = threatList;
    }

    public AnalysisResult Analyze(string input)
    {
        var url = ParsedUrl.Parse(input);
        var features = UrlFeatureExtractor.Extract(url, out var brand);
        var (indicators, ruleScore) = RiskExplainer.Explain(url, features, brand);

        if (!url.IsValid)
            return new AnalysisResult(url, 0, null, 0, Oncelik.Temiz, 0, brand, indicators, false, "Bağlantı biçimini kontrol edin.");

        double? modelScore = _scorer is null ? null : _scorer.PredictProbability(UrlFeatureExtractor.ForModel(features));

        // Ulusal zararlı bağlantı listesi kesin bir kaynaktır: tahmin değil, kayıtlı tespittir.
        if (_threatList is not null && _threatList.TryMatch(url, out var matched))
        {
            var list = new List<Indicator>(indicators.Count + 1)
            {
                new($"{_threatList.SourceName} zararlı bağlantı listesinde",
                    $"\"{matched}\" Ulusal Siber Olaylara Müdahale Merkezi tarafından zararlı olarak listelenmiş. Bu bir tahmin değil, kayıtlı bir tespittir.",
                    Severity.Yuksek, 5.0)
            };
            list.AddRange(indicators);
            var impactList = brand.IsSuspicious
                ? brand.Brand!.Tur switch { KurumTuru.Kamu => 1.30, KurumTuru.Finans => 1.25, _ => 1.10 }
                : 1.0;
            return new AnalysisResult(url, Math.Max(0.99, modelScore ?? 0), modelScore, ruleScore, Oncelik.Kritik,
                Math.Min(100, 99 * impactList), brand, list, false,
                $"{_threatList.SourceName} listesinde kayıtlı. Engelleyin; bağlantıyı alan kullanıcıları belirleyin ve bilgi girdilerse şifrelerini değiştirmelerini sağlayın.",
                matched);
        }

        // Model varsa ana karar modelindir; kural motoru ikinci görüş olarak çalışır. Üç istisna vardır:
        //  1) Kesin kural kanıtı (homograf, gizlenmiş IP): model alan adının görünüşüne bakar ve bu hileleri göremez;
        //     kural motoru bunları kesin olarak yakalar. Bu durumda yüksek olan skor geçerlidir.
        //  2) Resmi alan adı: kesin bilgidir, skor aşağı çekilir.
        //  3) Kısaltma servisi (bit.ly vb.): gerçek hedef görünmez; alan adının itibarı hedef hakkında bilgi vermez.
        //     Karar "şüpheli, hedefi görmeden açmayın" düzeyinde tutulur.
        var decisiveRule = brand.Kind == BrandMatchKind.Homograph || indicators.Any(i => i.Title == "Gizlenmiş IP adresi");
        var isOfficial = brand.Kind == BrandMatchKind.Official;
        var isShortener = BrandCatalog.Shorteners.Contains(url.RegisteredDomain);

        var final = modelScore ?? ruleScore;
        if (decisiveRule) final = Math.Max(final, ruleScore);
        if (isOfficial) final = Math.Min(final, 0.15);
        if (isShortener && !decisiveRule) final = Math.Min(final, 0.65);

        // Çelişki yalnızca iki yöntem de belirsiz bir durumda farklı sonuca vardığında anlamlıdır.
        var conflict = modelScore is not null && !decisiveRule && !isOfficial && !isShortener
                       && Math.Abs(modelScore.Value - ruleScore) >= 0.5;

        // Etki çarpanı: kamu ve finans kurumlarını taklit eden bağlantılar daha büyük zarar doğurur.
        var impact = brand.IsSuspicious
            ? brand.Brand!.Tur switch { KurumTuru.Kamu => 1.30, KurumTuru.Finans => 1.25, _ => 1.10 }
            : 1.0;
        var priorityScore = Math.Min(100, final * 100 * impact);

        var priority = Classify(final, priorityScore);
        if (conflict && priority < Oncelik.Orta) priority = Oncelik.Orta;

        return new AnalysisResult(url, final, modelScore, ruleScore, priority, priorityScore, brand, indicators, conflict,
            isShortener && priority <= Oncelik.Orta
                ? "Kısaltılmış bağlantı: gerçek hedef gizli. Açmadan önce bir bağlantı genişletme servisiyle hedefi görün ve hedefi ayrıca kontrol edin."
                : Recommend(priority, conflict, brand));
    }

    public IReadOnlyList<AnalysisResult> AnalyzeMany(IEnumerable<string> inputs) => inputs
        .Where(s => !string.IsNullOrWhiteSpace(s))
        .Select(s => s.Trim())
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .Select(Analyze)
        .OrderByDescending(r => r.Priority)
        .ThenByDescending(r => r.PriorityScore)
        .ToList();

    private Oncelik Classify(double score, double priorityScore)
    {
        if (score >= Threshold)
        {
            if (priorityScore >= 95) return Oncelik.Kritik;
            if (priorityScore >= 80) return Oncelik.Yuksek;
            return Oncelik.Orta;
        }
        return score >= Threshold - 0.2 ? Oncelik.Izle : Oncelik.Temiz;
    }

    private static string Recommend(Oncelik p, bool conflict, BrandMatch brand)
    {
        if (conflict) return "Model ve kural motoru farklı sonuç veriyor. Otomatik karar verilmemeli, analist incelemeli.";
        return p switch
        {
            Oncelik.Kritik => brand.Brand is not null
                ? $"Engelleme listesine alın ve {brand.Brand.Name} kullanıcılarına yönelik uyarı yayınlanmasını değerlendirin."
                : "Engelleme listesine alın; bağlantıyı alan kullanıcıları belirleyin.",
            Oncelik.Yuksek => "Engelleme listesine alın; aynı alan adındaki diğer bağlantıları tarayın.",
            Oncelik.Orta => "Analist kuyruğuna alın; alan adı kayıt tarihi ve barındırma bilgisi ayrıca doğrulanmalı.",
            Oncelik.Izle => "Şimdilik engellemeyin; izleme listesinde tutun.",
            _ => "İşlem gerekmiyor."
        };
    }
}
