using System.Security.Cryptography;
using Microsoft.ML;
using OltaRadar.Core;

namespace OltaRadar.ML;

/// <summary>
/// Modeli eğitir, test eder ve raporunu çıkarır.
/// Hem masaüstü uygulaması (ilk açılışta) hem de OltaRadar.Trainer konsol aracı bu sınıfı kullanır.
///
/// Veri seti: PhiUSIIL Phishing URL Dataset (UCI, 2024). PhiUSIIL'de label = 1 meşru, label = 0 oltalamadır.
/// </summary>
public static class ModelTrainer
{
    public const string ModelFileName = "oltaradar_model.zip";
    public const string ReportFileName = "oltaradar_rapor.json";
    public const string DataFileName = "PhiUSIIL_Phishing_URL_Dataset.csv";
    public const string TurkeyDataFileName = "turkiye_egitim.csv";
    public const string ExternalTestFileName = "dis_dogrulama.csv";
    public const string UsomListFileName = "usom_zararli_baglantilar.txt";

    /// <param name="TurkeyDataPath">Türkiye verisi (USOM zararlı + meşru siteler). Etiket düzeni PhiUSIIL ile aynı: 0 = zararlı.</param>
    /// <param name="ExternalTestPath">Kilitli dış doğrulama kümesi. Eğitimde kullanılmaz, yalnızca ölçüm içindir.</param>
    /// <param name="TurkeyLegitWeight">Meşru Türk sitelerinin örnek ağırlığı. Bunlar az olduğu için ağırlıklandırılmazsa
    /// model "Türkçe/.tr ise zararlıdır" gibi sahte bir ilişki öğrenir.</param>
    public sealed record Options(
        string DataPath,
        string OutputDir,
        string UrlColumn = "URL",
        string LabelColumn = "label",
        string PhishingValue = "0",
        string? TurkeyDataPath = null,
        string? ExternalTestPath = null,
        float TurkeyLegitWeight = 10f);

    public static Options DefaultOptions() => new(
        ProjectLocator.DataPath, ProjectLocator.ModelsDir,
        TurkeyDataPath: File.Exists(ProjectLocator.TurkeyDataPath) ? ProjectLocator.TurkeyDataPath : null,
        ExternalTestPath: File.Exists(ProjectLocator.ExternalTestPath) ? ProjectLocator.ExternalTestPath : null);

    public static ModelReport Train(Options o, IProgress<string>? progress = null)
    {
        void Say(string s) => progress?.Report(s);

        Directory.CreateDirectory(o.OutputDir);

        // 1) Veriyi oku; özellikleri uygulamanın kullandığı aynı çıkarıcıyla hesapla
        Say("Veri okunuyor (1/5)");
        var rows = ReadRows(o);
        var phishing = rows.Count(r => r.Label);
        var legit = rows.Count - phishing;
        var turkeyCount = rows.Count(r => r.Source > 0);

        // 2) %80 eğitim, %20 test
        Say("Veri ayrılıyor (2/5)");
        var ml = new MLContext(seed: 42);
        var split = ml.Data.TrainTestSplit(ml.Data.LoadFromEnumerable(rows), testFraction: 0.2, seed: 42);

        // 3) Gradyan artırmalı karar ağaçları
        Say("Model eğitiliyor (3/5)");
        var model = Estimator(ml).Fit(split.TrainSet);

        // 4) Değerlendirme
        Say("Model test ediliyor (4/5)");
        var predictions = model.Transform(split.TestSet);
        var m = ml.BinaryClassification.Evaluate(predictions, labelColumnName: nameof(UrlInput.Label));
        var scored = ml.Data.CreateEnumerable<ScoredRow>(predictions, reuseRowObject: false).ToList();

        var report = new ModelReport
        {
            Dataset = Path.GetFileName(o.DataPath),
            TrainedAt = DateTime.Now,
            TrainCount = rows.Count - scored.Count,
            TestCount = scored.Count,
            PhishingCount = phishing,
            LegitimateCount = legit,
            Accuracy = m.Accuracy,
            Auc = m.AreaUnderRocCurve,
            F1 = m.F1Score,
            Precision = m.PositivePrecision,
            Recall = m.PositiveRecall,
            TruePositive = scored.Count(s => s.Label && s.Probability >= 0.5f),
            FalseNegative = scored.Count(s => s.Label && s.Probability < 0.5f),
            FalsePositive = scored.Count(s => !s.Label && s.Probability >= 0.5f),
            TrueNegative = scored.Count(s => !s.Label && s.Probability < 0.5f),
            Thresholds = ThresholdTable(scored),
            TurkeyCount = turkeyCount,
            PhiUsiilTestAccuracy = AccuracyOf(scored.Where(r => r.Source == 0)),
            TurkeyTestAccuracy = AccuracyOf(scored.Where(r => r.Source > 0))
        };

        // Kilitli dış doğrulama: eğitimde hiç görülmemiş USOM adresleri ve meşru siteler
        if (o.ExternalTestPath is not null && File.Exists(o.ExternalTestPath))
        {
            Say("Dış doğrulama yapılıyor");
            report.External = ExternalValidation(ml, model, o.ExternalTestPath);
        }

        // Permütasyon önemi: bir özellik (veya özellik grubu) karıştırılınca AUC ne kadar düşüyor?
        // Uzantı göstergeleri ve harf dizilimi parçaları tek tek değil, grup olarak ölçülür.
        var testRows = ml.Data.CreateEnumerable<UrlInput>(split.TestSet, reuseRowObject: false).Take(15000).ToList();
        var baseAuc = Auc(ScoreRows(ml, model, testRows));
        var rnd = new Random(7);
        foreach (var (name, indices) in FeatureGroups())
        {
            var order = Enumerable.Range(0, testRows.Count).OrderBy(_ => rnd.Next()).ToArray();
            var permuted = testRows.Select((r, i) =>
            {
                var copy = (float[])r.Features.Clone();
                foreach (var fi in indices) copy[fi] = testRows[order[i]].Features[fi];
                return new UrlInput { Label = r.Label, Features = copy };
            }).ToList();
            report.TopFeatures.Add(new FeatureImpact { Name = name, AucDrop = baseAuc - Auc(ScoreRows(ml, model, permuted)) });
        }
        report.TopFeatures = report.TopFeatures.OrderByDescending(f => f.AucDrop).Take(10).ToList();

        // 5) Kaydet; model dosyasının özeti bütünlük denetimi için rapora yazılır
        Say("Model kaydediliyor (5/5)");
        var modelPath = Path.Combine(o.OutputDir, ModelFileName);
        ml.Model.Save(model, split.TrainSet.Schema, modelPath);
        using (var stream = File.OpenRead(modelPath))
            report.ModelSha256 = Convert.ToHexString(SHA256.HashData(stream));
        report.Save(Path.Combine(o.OutputDir, ReportFileName));

        return report;
    }

    /// <summary>
    /// k katlı çapraz doğrulama: veri k parçaya bölünür, her parça bir kez test kümesi olur.
    /// Tek bir eğitim/test ayrımının şansa bağlı olmadığını gösterir. Her katın doğruluğunu döndürür.
    /// </summary>
    public static IReadOnlyList<double> CrossValidate(Options o, int folds = 5, IProgress<string>? progress = null)
    {
        progress?.Report($"Veri okunuyor ({folds} katlı çapraz doğrulama)");
        var rows = ReadRows(o);
        var ml = new MLContext(seed: 42);
        var data = ml.Data.LoadFromEnumerable(rows);
        progress?.Report("Modeller eğitiliyor");
        var results = ml.BinaryClassification.CrossValidate(data, Estimator(ml), numberOfFolds: folds,
            labelColumnName: nameof(UrlInput.Label), seed: 42);
        return results.Select(r => r.Metrics.Accuracy).ToList();
    }

    private static IEstimator<ITransformer> Estimator(MLContext ml) =>
        ml.BinaryClassification.Trainers.FastTree(
            labelColumnName: nameof(UrlInput.Label),
            featureColumnName: nameof(UrlInput.Features),
            exampleWeightColumnName: nameof(UrlInput.Weight),
            numberOfLeaves: 63,
            numberOfTrees: 600,
            minimumExampleCountPerLeaf: 20,
            learningRate: 0.1);

    private static List<UrlInput> ReadRows(Options o)
    {
        if (!File.Exists(o.DataPath))
            throw new FileNotFoundException("Veri seti bulunamadı.", o.DataPath);

        var rows = new List<UrlInput>();
        using var reader = new StreamReader(o.DataPath);
        var header = CsvParser.SplitLine(reader.ReadLine() ?? "");
        var urlIdx = header.FindIndex(h => h.Trim().Trim('\uFEFF').Equals(o.UrlColumn, StringComparison.OrdinalIgnoreCase));
        var lblIdx = header.FindIndex(h => h.Trim().Trim('\uFEFF').Equals(o.LabelColumn, StringComparison.OrdinalIgnoreCase));
        if (urlIdx < 0 || lblIdx < 0)
            throw new InvalidDataException($"'{o.UrlColumn}' veya '{o.LabelColumn}' sütunu bulunamadı.");

        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var cols = CsvParser.SplitLine(line);
            if (cols.Count <= Math.Max(urlIdx, lblIdx)) continue;
            var url = ParsedUrl.Parse(cols[urlIdx]);
            if (!url.IsValid) continue;
            rows.Add(new UrlInput
            {
                Label = cols[lblIdx].Trim() == o.PhishingValue,
                Features = UrlFeatureExtractor.ForModel(UrlFeatureExtractor.Extract(url))
            });
        }

        if (o.TurkeyDataPath is not null)
            foreach (var (url, label, group) in ReadLabeled(o.TurkeyDataPath))
                rows.Add(new UrlInput
                {
                    Label = label == "0",
                    Features = UrlFeatureExtractor.ForModel(UrlFeatureExtractor.Extract(url)),
                    Weight = group == "trlegit" ? o.TurkeyLegitWeight : 1f,
                    Source = 1f
                });

        if (rows.All(r => r.Label) || rows.All(r => !r.Label))
            throw new InvalidDataException("Veri setinde iki sınıftan biri hiç yok; etiket ayarını kontrol edin.");
        return rows;
    }

    /// <summary>URL, label, grup sütunlu dosyaları okur (Türkiye verisi ve dış doğrulama kümesi).</summary>
    private static IEnumerable<(ParsedUrl Url, string Label, string Group)> ReadLabeled(string path)
    {
        using var reader = new StreamReader(path);
        var header = CsvParser.SplitLine(reader.ReadLine() ?? "");
        int ui = header.IndexOf("URL"), li = header.IndexOf("label"), gi = header.IndexOf("grup");
        if (ui < 0 || li < 0 || gi < 0) throw new InvalidDataException($"{Path.GetFileName(path)}: URL, label, grup sütunları bekleniyor.");
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var c = CsvParser.SplitLine(line);
            if (c.Count <= Math.Max(ui, Math.Max(li, gi))) continue;
            var url = ParsedUrl.Parse(c[ui]);
            if (url.IsValid) yield return (url, c[li].Trim(), c[gi].Trim());
        }
    }

    private static readonly Dictionary<string, string> ExternalGroupNames = new()
    {
        ["usom"] = "USOM zararlı bağlantıları (kilitli küme)",
        ["alexa_tr"] = "Popüler Türk siteleri (.tr)",
        ["tranco_tr"] = "Tranco listesindeki Türk siteleri",
        ["tranco_global"] = "Dünyanın popüler siteleri (Tranco)"
    };

    private static List<ExternalRow> ExternalValidation(MLContext ml, ITransformer model, string path)
    {
        var items = ReadLabeled(path).ToList();
        var inputs = items.Select(i => new UrlInput
        {
            Label = i.Label == "0",
            Features = UrlFeatureExtractor.ForModel(UrlFeatureExtractor.Extract(i.Url))
        }).ToList();
        var scored = ScoreRows(ml, model, inputs);

        return items.Select((item, idx) => (item.Group, scored[idx]))
            .GroupBy(x => x.Group)
            .Select(g => new ExternalRow
            {
                Group = g.Key,
                Description = ExternalGroupNames.GetValueOrDefault(g.Key, g.Key),
                Count = g.Count(),
                IsMalicious = g.First().Item2.Label,
                Rate = g.Count(x => x.Item2.Probability >= 0.5f) / (double)g.Count()
            })
            .OrderByDescending(r => r.IsMalicious).ThenByDescending(r => r.Count)
            .ToList();
    }

    private static double AccuracyOf(IEnumerable<ScoredRow> rows)
    {
        var list = rows.ToList();
        return list.Count == 0 ? 0 : list.Count(r => (r.Probability >= 0.5f) == r.Label) / (double)list.Count;
    }

    private static IEnumerable<(string Name, int[] Indices)> FeatureGroups()
    {
        foreach (var i in UrlFeatureExtractor.ModelFeatureIndices.Where(i => i < UrlFeatureExtractor.TldStart))
            yield return (UrlFeatureExtractor.FeatureNames[i], new[] { i });
        yield return ("Uzantı (TLD) itibarı", Enumerable.Range(UrlFeatureExtractor.TldStart, UrlFeatureExtractor.LetterStart - UrlFeatureExtractor.TldStart).ToArray());
        yield return ("Harf dağılımı", Enumerable.Range(UrlFeatureExtractor.LetterStart, 26).ToArray());
        yield return ("Harf ikilileri (doğallık)", Enumerable.Range(UrlFeatureExtractor.BigramStart, UrlFeatureExtractor.BigramBins).ToArray());
        yield return ("Harf üçlüleri (doğallık)", Enumerable.Range(UrlFeatureExtractor.TrigramStart, UrlFeatureExtractor.TrigramBins).ToArray());
        yield return ("Alt alan adı yapısı", Enumerable.Range(UrlFeatureExtractor.SubStart, 6).ToArray());
    }

    private static List<ThresholdRow> ThresholdTable(List<ScoredRow> scored)
    {
        var pos = scored.Count(s => s.Label);
        var neg = scored.Count - pos;
        var list = new List<ThresholdRow>();
        for (var t = 0.05; t <= 0.951; t += 0.05)
        {
            var th = Math.Round(t, 2);
            var tp = scored.Count(s => s.Label && s.Probability >= th);
            var fp = scored.Count(s => !s.Label && s.Probability >= th);
            list.Add(new ThresholdRow
            {
                Threshold = th,
                Recall = pos == 0 ? 0 : (double)tp / pos,
                Precision = tp + fp == 0 ? 1 : (double)tp / (tp + fp),
                FalseAlarmsPer1000 = neg == 0 ? 0 : 1000.0 * fp / neg,
                MissedPer1000 = pos == 0 ? 0 : 1000.0 * (pos - tp) / pos
            });
        }
        return list;
    }

    private static List<ScoredRow> ScoreRows(MLContext ml, ITransformer model, List<UrlInput> rows) =>
        ml.Data.CreateEnumerable<ScoredRow>(model.Transform(ml.Data.LoadFromEnumerable(rows)), reuseRowObject: false).ToList();

    /// <summary>Mann-Whitney yöntemiyle AUC: rastgele bir oltalamanın rastgele bir meşrudan yüksek puan alma olasılığı.</summary>
    private static double Auc(List<ScoredRow> rows)
    {
        var sorted = rows.OrderBy(r => r.Probability).ToList();
        double rankSum = 0;
        var i = 0;
        while (i < sorted.Count)
        {
            var j = i;
            while (j + 1 < sorted.Count && sorted[j + 1].Probability == sorted[i].Probability) j++;
            var avgRank = (i + j) / 2.0 + 1;
            for (var k = i; k <= j; k++) if (sorted[k].Label) rankSum += avgRank;
            i = j + 1;
        }
        double pos = rows.Count(r => r.Label), neg = rows.Count - pos;
        return pos == 0 || neg == 0 ? 0 : (rankSum - pos * (pos + 1) / 2) / (pos * neg);
    }
}

/// <summary>Uygulamanın çalıştığı yerden yukarı doğru proje kökünü (data ve models klasörleri) bulur.</summary>
public static class ProjectLocator
{
    public static string FindRoot()
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            var dir = new DirectoryInfo(start);
            while (dir is not null)
            {
                if (File.Exists(Path.Combine(dir.FullName, "OltaRadar.sln")) ||
                    File.Exists(Path.Combine(dir.FullName, "data", ModelTrainer.DataFileName)))
                    return dir.FullName;
                dir = dir.Parent;
            }
        }
        return AppContext.BaseDirectory;
    }

    public static string ModelsDir => Path.Combine(FindRoot(), "models");
    public static string DataPath => Path.Combine(FindRoot(), "data", ModelTrainer.DataFileName);
    public static string TurkeyDataPath => Path.Combine(FindRoot(), "data", ModelTrainer.TurkeyDataFileName);
    public static string ExternalTestPath => Path.Combine(FindRoot(), "data", ModelTrainer.ExternalTestFileName);
    public static string UsomListPath => Path.Combine(FindRoot(), "data", ModelTrainer.UsomListFileName);
}
