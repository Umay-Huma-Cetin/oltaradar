using Microsoft.ML;
using Microsoft.ML.Data;
using OltaRadar.Core;

namespace OltaRadar.ML;

/// <summary>Modelin girdi satırı. Label = true oltalama demektir.</summary>
public sealed class UrlInput
{
    public bool Label { get; set; }

    [VectorType(UrlFeatureExtractor.FeatureCount)]
    public float[] Features { get; set; } = new float[UrlFeatureExtractor.FeatureCount];

    /// <summary>Eğitimde örnek ağırlığı. Az sayıdaki meşru Türk sitesinin sesini duyurmak için kullanılır.</summary>
    public float Weight { get; set; } = 1f;

    /// <summary>Verinin kaynağı: 0 = PhiUSIIL, 1 = Türkiye verisi. Sonuçları kaynağa göre ayrı raporlamak için.</summary>
    public float Source { get; set; }
}

public sealed class UrlPrediction
{
    [ColumnName("PredictedLabel")]
    public bool PredictedLabel { get; set; }

    public float Probability { get; set; }

    public float Score { get; set; }
}

/// <summary>Test kümesindeki tahminleri eşik analizine aktarmak için kullanılır.</summary>
public sealed class ScoredRow
{
    public bool Label { get; set; }
    public float Probability { get; set; }
    public float Source { get; set; }
}

/// <summary>Kaydedilmiş modeli yükleyip Core katmanına olasılık sağlayan sınıf.</summary>
public sealed class MlNetScorer : IPhishingScorer, IDisposable
{
    private readonly PredictionEngine<UrlInput, UrlPrediction> _engine;
    private readonly object _lock = new();

    public MlNetScorer(string modelPath)
    {
        var ml = new MLContext();
        var model = ml.Model.Load(modelPath, out _);
        _engine = ml.Model.CreatePredictionEngine<UrlInput, UrlPrediction>(model);
    }

    public float PredictProbability(float[] features)
    {
        // PredictionEngine iş parçacığı güvenli değildir.
        lock (_lock)
            return _engine.Predict(new UrlInput { Features = features }).Probability;
    }

    public void Dispose() => _engine.Dispose();
}
