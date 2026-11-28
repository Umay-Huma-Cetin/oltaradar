using System.Text.Json;

namespace OltaRadar.ML;

/// <summary>
/// Eğitim sonunda modele eşlik eden rapor. Uygulama bu dosyadan eşik ödünleşimini
/// (kaçırılan oltalama ile yanlış alarm arasındaki denge) analiste gösterir.
/// </summary>
public sealed class ModelReport
{
    public string Dataset { get; set; } = "";
    /// <summary>Model dosyasının SHA-256 özeti. Uygulama açılışta dosyanın değiştirilmediğini bununla doğrular.</summary>
    public string? ModelSha256 { get; set; }
    public DateTime TrainedAt { get; set; }
    public int TrainCount { get; set; }
    public int TestCount { get; set; }
    public int PhishingCount { get; set; }
    public int LegitimateCount { get; set; }
    public double Accuracy { get; set; }
    public double Auc { get; set; }
    public double F1 { get; set; }
    public double Precision { get; set; }
    public double Recall { get; set; }
    public long TruePositive { get; set; }
    public long FalsePositive { get; set; }
    public long TrueNegative { get; set; }
    public long FalseNegative { get; set; }
    /// <summary>Ortak test kümesinin yalnızca PhiUSIIL kısmındaki doğruluk.</summary>
    public double PhiUsiilTestAccuracy { get; set; }
    /// <summary>Ortak test kümesinin yalnızca Türkiye verisi kısmındaki doğruluk.</summary>
    public double TurkeyTestAccuracy { get; set; }
    public int TurkeyCount { get; set; }
    /// <summary>Kilitli dış doğrulama: eğitimde hiç kullanılmayan ve geliştirme sırasında incelenmeyen adresler.</summary>
    public List<ExternalRow> External { get; set; } = new();
    public List<ThresholdRow> Thresholds { get; set; } = new();
    public List<FeatureImpact> TopFeatures { get; set; } = new();

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Options));

    public static ModelReport? Load(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<ModelReport>(File.ReadAllText(path)) : null;

    /// <summary>İstenen eşiğe en yakın satırı döndürür.</summary>
    public ThresholdRow? Nearest(double threshold) =>
        Thresholds.OrderBy(t => Math.Abs(t.Threshold - threshold)).FirstOrDefault();
}

public sealed class ExternalRow
{
    public string Group { get; set; } = "";
    public string Description { get; set; } = "";
    public int Count { get; set; }
    /// <summary>Zararlı grupta yakalanan oranı, meşru grupta yanlış alarm oranı (eşik 0,5).</summary>
    public double Rate { get; set; }
    public bool IsMalicious { get; set; }
}

public sealed class ThresholdRow
{
    public double Threshold { get; set; }
    /// <summary>Oltalamaların ne kadarı yakalanıyor.</summary>
    public double Recall { get; set; }
    /// <summary>Alarm verilenlerin ne kadarı gerçekten oltalama.</summary>
    public double Precision { get; set; }
    /// <summary>Her 1000 meşru bağlantıda kaç yanlış alarm.</summary>
    public double FalseAlarmsPer1000 { get; set; }
    /// <summary>Her 1000 oltalamada kaç tanesi kaçırılıyor.</summary>
    public double MissedPer1000 { get; set; }
}

public sealed class FeatureImpact
{
    public string Name { get; set; } = "";
    /// <summary>Özellik karıştırıldığında AUC'deki düşüş. Büyük değer = model bu özelliğe çok dayanıyor.</summary>
    public double AucDrop { get; set; }
}
