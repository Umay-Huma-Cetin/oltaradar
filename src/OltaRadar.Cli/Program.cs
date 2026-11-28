using System.Text;
using OltaRadar.Core;

// OltaRadar komut satırı aracı: modelsiz, yalnızca kural motoruyla hızlı ön tarama.
// Kullanım:
//   oltaradar <bağlantı>                 tek bağlantıyı ayrıntılı inceler
//   oltaradar --dosya liste.txt          listeyi önceliğe göre sıralar
//   oltaradar --dosya liste.txt --esik 0.6

Console.OutputEncoding = Encoding.UTF8;

if (args.Length == 0)
{
    Console.WriteLine("Kullanım: oltaradar <bağlantı>  |  oltaradar --dosya <liste.txt|.csv> [--esik 0.5]");
    return 1;
}

// USOM listesi varsa (proje klasöründe data/usom_zararli_baglantilar.txt) kayıtlı zararlı adresler de denetlenir.
IThreatList? usom = null;
for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
{
    var candidate = Path.Combine(dir.FullName, "data", "usom_zararli_baglantilar.txt");
    if (File.Exists(candidate)) { usom = UsomList.Load(candidate); break; }
}
var engine = new TriageEngine(null, usom);
var esikIdx = Array.IndexOf(args, "--esik");
if (esikIdx >= 0 && esikIdx + 1 < args.Length &&
    double.TryParse(args[esikIdx + 1], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var esik))
    engine.Threshold = esik;

var dosyaIdx = Array.IndexOf(args, "--dosya");
if (dosyaIdx >= 0 && dosyaIdx + 1 < args.Length)
{
    var results = engine.AnalyzeMany(UrlListReader.Read(args[dosyaIdx + 1]));
    Console.WriteLine($"{"ÖNCELİK",-8} {"RİSK",5}  {"HEDEF KURUM",-16} {"ANA GEREKÇE",-36} BAĞLANTI");
    Console.WriteLine(new string('-', 130));
    foreach (var r in results)
        Console.WriteLine($"{r.PriorityText,-8} {r.FinalScore,5:P0}  {Kisalt(r.TargetText, 16),-16} {Kisalt(r.TopReason, 36),-36} {r.Url.Original}");

    Console.WriteLine();
    foreach (var g in results.GroupBy(r => r.Priority).OrderByDescending(g => g.Key))
        Console.WriteLine($"  {g.First().PriorityText,-8}: {g.Count()}");
    return 0;
}

var res = engine.Analyze(args[0]);
Console.WriteLine($"Bağlantı      : {res.Url.Original}");
Console.WriteLine($"Kayıtlı alan  : {res.Url.RegisteredDomain}");
Console.WriteLine($"Risk          : {res.FinalScore:P0}   Öncelik: {res.PriorityText}");
Console.WriteLine($"Hedef kurum   : {res.TargetText}");
Console.WriteLine($"Öneri         : {res.Recommendation}");
Console.WriteLine("Gerekçeler:");
foreach (var i in res.Indicators)
    Console.WriteLine($"  [{i.Severity}] {i.Title}: {i.Explanation}");
return 0;

static string Kisalt(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";
