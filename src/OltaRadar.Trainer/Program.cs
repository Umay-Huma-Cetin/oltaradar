using System.Diagnostics;
using System.Text;
using OltaRadar.Core;
using OltaRadar.ML;

// OltaRadar model eğitimi (konsol aracı)
// Masaüstü uygulaması modeli ilk açılışta kendisi eğitir; bu araç modeli yeniden eğitip
// sonuçları ayrıntılı görmek içindir. İsteğe bağlı: --veri <csv> --cikti <klasör> --oltalama-degeri 0 --capraz-dogrulama
// Not: bu araçla yeniden eğitilen model, yönetici panelinden onaylanana kadar uygulamada kullanılmaz.

Console.OutputEncoding = Encoding.UTF8;

var veri = Arg("--veri") ?? ProjectLocator.DataPath;
var cikti = Arg("--cikti") ?? ProjectLocator.ModelsDir;
var oltalamaDegeri = Arg("--oltalama-degeri") ?? "0";

if (!File.Exists(veri))
{
    Console.WriteLine($"Veri seti bulunamadı: {veri}");
    return 1;
}

var sw = Stopwatch.StartNew();

// İsteğe bağlı: --capraz-dogrulama ile 5 katlı çapraz doğrulama (5 model eğitir, uzun sürer)
if (args.Contains("--capraz-dogrulama"))
{
    var accs = ModelTrainer.CrossValidate(ModelTrainer.DefaultOptions() with { DataPath = veri, OutputDir = cikti, PhishingValue = oltalamaDegeri }, 5,
        new Progress<string>(s => Console.WriteLine("  " + s)));
    Console.WriteLine();
    Console.WriteLine("5 katlı çapraz doğrulama doğruluğu: " + string.Join("  ", accs.Select(a => a.ToString("P2"))));
    Console.WriteLine($"Ortalama: {accs.Average():P2}   En düşük: {accs.Min():P2}   ({sw.Elapsed.TotalMinutes:0.0} dk)");
    return 0;
}

var report = ModelTrainer.Train(
    ModelTrainer.DefaultOptions() with { DataPath = veri, OutputDir = cikti, PhishingValue = oltalamaDegeri },
    new Progress<string>(s => Console.WriteLine("  " + s)));

// Progress<T> bildirimleri arka planda gelir; sonuçlar yazılmadan önce kısa bir bekleme.
Thread.Sleep(100);

Console.WriteLine();
Console.WriteLine("================ SONUÇ ================");
Console.WriteLine($"Bağlantı sayısı     : {report.PhishingCount + report.LegitimateCount:N0} (oltalama {report.PhishingCount:N0}, meşru {report.LegitimateCount:N0})");
Console.WriteLine($"Doğruluk (Accuracy) : {report.Accuracy:P2}");
Console.WriteLine($"AUC                 : {report.Auc:F4}");
Console.WriteLine($"Kesinlik (Precision): {report.Precision:P2}");
Console.WriteLine($"Duyarlılık (Recall) : {report.Recall:P2}");
Console.WriteLine($"F1                  : {report.F1:P2}");
Console.WriteLine($"Karışıklık matrisi  : DP={report.TruePositive}  YN={report.FalseNegative}  YP={report.FalsePositive}  DN={report.TrueNegative}");
Console.WriteLine($"Yalnız PhiUSIIL test: {report.PhiUsiilTestAccuracy:P2}   Yalnız Türkiye test: {report.TurkeyTestAccuracy:P2}");
if (report.External.Count > 0)
{
    Console.WriteLine();
    Console.WriteLine("Kilitli dış doğrulama (eğitimde hiç kullanılmadı):");
    foreach (var x in report.External)
        Console.WriteLine($"  {x.Description,-44} {(x.IsMalicious ? "yakalanan" : "yanlış alarm"),-13} {x.Rate,7:P1}  (n={x.Count:N0})");
}
Console.WriteLine();
Console.WriteLine("Eşik   Yakalanan   1000 meşruda yanlış alarm   1000 oltalamada kaçan");
foreach (var t in report.Thresholds.Where(t => Math.Abs(t.Threshold * 10 - Math.Round(t.Threshold * 10)) < 1e-6))
    Console.WriteLine($"{t.Threshold,4:0.0}   {t.Recall,9:P1}   {t.FalseAlarmsPer1000,25:0.0}   {t.MissedPer1000,21:0.0}");
Console.WriteLine();
Console.WriteLine("Modelin en çok dayandığı özellikler:");
foreach (var f in report.TopFeatures)
    Console.WriteLine($"  {f.Name,-32} AUC düşüşü: {f.AucDrop:F4}");

// Türkçe örneklerle ek kontrol
var ornek = Path.Combine(ProjectLocator.FindRoot(), "samples", "ornek_baglantilar.txt");
if (File.Exists(ornek))
{
    using var scorer = new MlNetScorer(Path.Combine(cikti, ModelTrainer.ModelFileName));
    var engine = new TriageEngine(scorer);
    Console.WriteLine();
    Console.WriteLine("Türkçe örnek listesi (model + kural motoru):");
    foreach (var r in engine.AnalyzeMany(UrlListReader.Read(ornek)))
        Console.WriteLine($"  {r.PriorityText,-7} model={r.ModelScore,5:P0} kural={r.RuleScore,5:P0}{(r.Conflict ? "  ÇELİŞKİ" : "")}  {r.Url.Original}");
}

Console.WriteLine();
Console.WriteLine($"Tamamlandı ({sw.Elapsed.TotalSeconds:0} sn).");
return 0;

string? Arg(string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
