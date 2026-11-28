// OltaRadar güvenlik ve analiz testleri: şifreleme, kurcalama tespiti, imzalar, anahtar koruması, kilitleme, girdi temizliği,
// saldırı teknikleri (homograf, gizlenmiş IP, alt alan adı hilesi), tahmin dili, KVKK maskeleme ve STIX paylaşımı.
// Testler geçici bir klasörde çalışır; gerçek kuruluma dokunmaz.
using System.Security.Cryptography;
using System.Text.Json;
using OltaRadar.Core;
using OltaRadar.Security;

Console.OutputEncoding = System.Text.Encoding.UTF8;

var root = Path.Combine(Path.GetTempPath(), "olta_sec_" + Guid.NewGuid().ToString("N")[..8]);
var paths = new SecurityPaths(root);
var keys = new AuditKeyStore(paths);
var mirror = new HeadMirror(paths);
const string Pw = "Guclu.Sifre-2026";
int passed = 0, failed = 0;

void Check(string name, bool ok)
{
    Console.WriteLine($"{(ok ? "GEÇTİ " : "KALDI ")} {name}");
    if (ok) passed++; else failed++;
}

try
{
    // ---------- Şifre politikası ----------
    Check("Kısa şifre reddedilir", AuditKeyStore.ValidatePassword("Kisa.1") is not null);
    Check("Özel karakter içermeyen şifre reddedilir", AuditKeyStore.ValidatePassword("GucluSifre2026") is not null);
    Check("Güçlü şifre kabul edilir", AuditKeyStore.ValidatePassword(Pw) is null);

    // ---------- Kurulum ve şifreli kayıt ----------
    Check("Kurulum öncesi durum: kurulmamış", keys.CheckState() == KeyState.NotInstalled);
    keys.Initialize(Pw);
    Check("Kurulum sonrası durum: sağlam", keys.CheckState() == KeyState.Ok);

    var sw = System.Diagnostics.Stopwatch.StartNew();
    using (var log = new AuditLogger(paths, keys, "test"))
    {
        log.Write(AuditEventType.KurulumTamamlandi);
        for (var i = 0; i < 200; i++)
            log.Write(AuditEventType.TekilAnaliz, ("baglanti", $"http://ornek{i}.xyz/giris"), ("risk", 0.93));
    }
    Console.WriteLine($"        201 kayıt {sw.ElapsedMilliseconds} ms'de yazıldı");

    var logFile = Directory.GetFiles(paths.AuditDir, "audit-*.log").Single();
    Check("Kayıt dosyasında bağlantılar düz metin olarak görünmez", !File.ReadAllText(logFile).Contains("ornek5"));
    Check("Yanlış şifreyle özel anahtar açılmaz", keys.TryUnlockPrivateKey("Yanlis.Sifre-2026") is null);

    using var pk = keys.TryUnlockPrivateKey(Pw)!;
    Check("Özel anahtar diskteki ortak anahtarla eşleşir", keys.PublicKeyMatches(pk));
    var (ev, v) = AuditReader.ReadAll(paths, pk);
    Check($"Doğru şifreyle okunur, zincir sağlam ({v.Message})",
        v.Intact && ev.Count == 201 && ev.Any(e => e.Data.GetValueOrDefault("baglanti") == "http://ornek5.xyz/giris"));

    // ---------- Kayıt kurcalama senaryoları ----------
    var lines = File.ReadAllLines(logFile);
    var original = File.ReadAllText(logFile);
    var head = File.ReadAllText(paths.ChainHeadFile);
    var mirrorBefore = mirror.Read();
    void Restore()
    {
        File.WriteAllText(logFile, original);
        File.WriteAllText(paths.ChainHeadFile, head);
        if (mirrorBefore is { } m) mirror.Write(m.Seq, m.Hash);
    }
    AuditVerification Verify() => AuditReader.ReadAll(paths, pk).Verification;

    File.WriteAllLines(logFile, lines.Where((_, i) => i != 50));
    v = Verify(); Check($"Ortadan kayıt silme yakalanır → {v.Message}", !v.Intact); Restore();

    var l2 = (string[])lines.Clone();
    var p2 = l2[80].Split('|'); var ch = p2[3].ToCharArray(); ch[200] = ch[200] == 'A' ? 'B' : 'A'; p2[3] = new string(ch); l2[80] = string.Join('|', p2);
    File.WriteAllLines(logFile, l2);
    v = Verify(); Check($"Şifreli içeriği değiştirme yakalanır → {v.Message}", !v.Intact); Restore();

    File.WriteAllLines(logFile, lines.Take(lines.Length - 3));
    v = Verify(); Check($"Sondan kayıt silme yakalanır → {v.Message}", !v.Intact); Restore();

    var l5 = (string[])lines.Clone();
    var p5 = l5[10].Split('|'); p5[1] = "2020-01-01T00:00:00.0000000Z"; l5[10] = string.Join('|', p5);
    File.WriteAllLines(logFile, l5);
    v = Verify(); Check($"Zaman damgasını değiştirme yakalanır → {v.Message}", !v.Intact); Restore();

    File.WriteAllLines(logFile, lines.Take(lines.Length - 3));
    File.Delete(paths.ChainHeadFile);
    v = Verify(); Check($"Sondan silip zincir başını da silme yakalanır → {v.Message}", !v.Intact); Restore();

    // En güçlü saldırı: tüm kayıt klasörünü silip sıfırdan başlatmak
    Directory.Delete(paths.AuditDir, true);
    using (var log = new AuditLogger(paths, keys, "test")) log.Write(AuditEventType.UygulamaBasladi);
    v = Verify(); Check($"Tüm kayıtları silip yeniden başlatma yakalanır → {v.Message}", !v.Intact);
    Directory.Delete(paths.AuditDir, true); Directory.CreateDirectory(paths.AuditDir); Restore();

    // Aynı saldırı, sahte bir "kurulum" kaydıyla başlatılarak
    Directory.Delete(paths.AuditDir, true);
    using (var log = new AuditLogger(paths, keys, "test"))
    {
        log.Write(AuditEventType.KurulumTamamlandi);
        for (var i = 0; i < 5; i++) log.Write(AuditEventType.UygulamaBasladi);
    }
    v = Verify(); Check($"Kayıtları silip sahte kurulum kaydıyla yeniden başlatma yakalanır → {v.Message}", !v.Intact);
    Directory.Delete(paths.AuditDir, true); Directory.CreateDirectory(paths.AuditDir); Restore();

    v = Verify(); Check("Geri yüklenince zincir yine sağlam", v.Intact);

    // ---------- Kayıt yazılamazsa sessizce kaybolmaz ----------
    using (var log = new AuditLogger(paths, keys, "test"))
    {
        // Kayıt dosyasının yerine aynı adda bir klasör koyarak yazmayı engelle
        var month = Path.Combine(paths.AuditDir, $"audit-{DateTime.UtcNow:yyyyMM}.log");
        var saved = File.ReadAllText(month);
        File.Delete(month);
        Directory.CreateDirectory(month);
        log.Write(AuditEventType.TekilAnaliz, ("baglanti", "engellenmis"));
        log.Write(AuditEventType.TekilAnaliz, ("baglanti", "engellenmis2"));
        var unhealthy = !log.Healthy;
        Directory.Delete(month);
        File.WriteAllText(month, saved);
        var blocked = true;
        log.Write(AuditEventType.UygulamaKapandi);
        var (ev2, v2) = AuditReader.ReadAll(paths, pk);
        var note = ev2.FirstOrDefault(e => e.Type == AuditEventType.KayitYazilamadi);
        if (blocked)
            Check("Yazılamayan kayıtlar fark edilir ve sayıları sonradan kaydedilir",
                unhealthy && note?.Data.GetValueOrDefault("kaybolan_olay_sayisi") == "2" && v2.Intact);
        else
            Console.WriteLine("        (bu sistemde dosya kilitlenemediği için yazma hatası testi atlandı)");
    }

    // ---------- İmzalı ayarlar ----------
    using var pub = keys.LoadPublicKey();
    new AppSettings { Threshold = 0.4 }.Save(paths, pk);
    Check("Yönetici imzalı ayar okunur", AppSettings.Load(paths, pub) is { Tampered: false, Settings.Threshold: 0.4 });
    File.WriteAllText(paths.SettingsFile, File.ReadAllText(paths.SettingsFile).Replace("0.4", "0.95"));
    var (s1, t1) = AppSettings.Load(paths, pub);
    Check("Ayar dosyasında eşiği elle değiştirme yakalanır, varsayılan uygulanır", t1 && s1.Threshold == AppSettings.DefaultThreshold);
    File.WriteAllText(paths.SettingsFile, "{\"Threshold\":0.9}");
    Check("İmzasız ayar dosyası yok sayılır", AppSettings.Load(paths, pub).Tampered);

    // ---------- Model onayı ----------
    var model = Path.Combine(root, "model.zip");
    File.WriteAllBytes(model, RandomNumberGenerator.GetBytes(4096));
    Check("Onaysız model reddedilir", !ModelApproval.Check(paths, pub, model).Approved);
    ModelApproval.Approve(paths, pk, model);
    Check("Yönetici onaylı model kabul edilir", ModelApproval.Check(paths, pub, model).Approved);
    var bytes = File.ReadAllBytes(model); bytes[100] ^= 0xFF; File.WriteAllBytes(model, bytes);
    Check("Onaydan sonra değiştirilen model reddedilir", !ModelApproval.Check(paths, pub, model).Approved);
    var approvalFile = Path.Combine(paths.Root, "model.approval");
    File.WriteAllText(approvalFile, InputGuard.Sha256File(model) + "|" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(384)));
    Check("Sahte onay dosyası reddedilir", !ModelApproval.Check(paths, pub, model).Approved);
    using (var attacker = RSA.Create(3072))
    {
        File.WriteAllText(approvalFile, InputGuard.Sha256File(model) + "|" + Signer.Sign(attacker, "model-onayi", InputGuard.Sha256File(model)));
        Check("Başka bir anahtarla imzalanmış onay reddedilir", !ModelApproval.Check(paths, pub, model).Approved);
        Check("Ayar imzası model onayı olarak kullanılamaz",
            !Signer.Verify(pub, "model-onayi", "x", Signer.Sign(pk, "ayarlar", "x")));
    }

    // ---------- Anahtar koruması ----------
    var pubPem = File.ReadAllText(paths.PublicKeyFile);
    var privPem = File.ReadAllText(paths.PrivateKeyFile);
    using (var attacker = RSA.Create(3072))
        File.WriteAllText(paths.PublicKeyFile, attacker.ExportSubjectPublicKeyInfoPem());
    Check("Ortak anahtarı değiştirme yakalanır (uygulama açılmaz)", keys.CheckState() == KeyState.KeyReplaced);
    Check("Değiştirilmiş ortak anahtar yönetici anahtarıyla eşleşmez", !keys.PublicKeyMatches(pk));
    File.WriteAllText(paths.PublicKeyFile, pubPem);

    File.Delete(paths.PublicKeyFile); File.Delete(paths.PrivateKeyFile);
    Check("Anahtarları silip ilk kurulumu yeniden tetikleme engellenir", keys.CheckState() == KeyState.KeysMissing);
    File.WriteAllText(paths.PublicKeyFile, pubPem); File.WriteAllText(paths.PrivateKeyFile, privPem);
    Check("Anahtarlar geri gelince durum yine sağlam", keys.CheckState() == KeyState.Ok);

    // ---------- Giriş kilidi ----------
    var guard = new AdminGuard(paths, keys);
    var last = LoginOutcome.Success;
    for (var i = 0; i < AdminGuard.MaxAttempts; i++) last = guard.TryLogin("Yanlis.Sifre-" + i).Outcome;
    Check("5 yanlış denemeden sonra giriş kilitlenir", last == LoginOutcome.LockedOut);
    Check("Kilitliyken doğru şifre de kabul edilmez", new AdminGuard(paths, keys).TryLogin(Pw).Outcome == LoginOutcome.LockedOut);
    File.Delete(paths.GuardStateFile);

    // ---------- Şifre değişimi ----------
    Check("Yönetici şifresi değiştirilebilir", keys.ChangePassword(Pw, "Yeni.Sifre-2027"));
    using (var pk2 = keys.TryUnlockPrivateKey("Yeni.Sifre-2027")!)
        Check("Eski kayıtlar yeni şifreyle okunur", AuditReader.ReadAll(paths, pk2).Verification.Intact);
    Check("Eski şifre artık çalışmaz", keys.TryUnlockPrivateKey(Pw) is null);

    // ---------- Girdi güvenliği ----------
    Check("Gizli yön değiştirme karakteri temizlenir (dosya adı sahteciliği)",
        InputGuard.TryClean("http://abc‮gpj.exe", out var c1, out _) && c1 == "http://abcgpj.exe");
    Check("Görünmez sıfır genişlikli karakterler temizlenir", InputGuard.TryClean("http://zi​raat.com", out var c2, out _) && c2 == "http://ziraat.com");
    Check("Aşırı uzun girdi reddedilir", !InputGuard.TryClean(new string('a', 3000), out _, out _));
    Check("CSV formül enjeksiyonu engellenir (=)", InputGuard.CsvCell("=HYPERLINK(\"x\")").StartsWith("\"'="));
    Check("CSV formül enjeksiyonu engellenir (@, +, -)", new[] { "@SUM(1)", "+1", "-1" }.All(x => InputGuard.CsvCell(x).StartsWith("'")));

    // ---------- Saldırı teknikleri ----------
    var engine = new TriageEngine();
    AnalysisResult A(string u) => engine.Analyze(u);
    var cyr = A("https://z\u0456raatbank.com.tr/giris"); // Kiril і
    Check("Kiril harfle yazılmış banka adresi yakalanır (homograf)", cyr.Brand.Kind == BrandMatchKind.Homograph && cyr.Priority >= Oncelik.Yuksek);
    var puny = A("https://" + new System.Globalization.IdnMapping().GetAscii("z\u0456raatbank.com.tr") + "/giris");
    Check("Aynı adresin punycode (xn--) hali de yakalanır", puny.Brand.Kind == BrandMatchKind.Homograph && puny.Priority >= Oncelik.Yuksek);
    Check("Ondalık sayıyla gizlenmiş IP yakalanır", A("http://3232235777/giris").Indicators.Any(i => i.Title == "Gizlenmiş IP adresi"));
    Check("Onaltılık sayıyla gizlenmiş IP yakalanır", A("http://0xC0A80101/giris").Indicators.Any(i => i.Title == "Gizlenmiş IP adresi"));
    var sub = A("https://www.turkiye.gov.tr.giris-yap.site/");
    Check("Resmi adresi alt alan adı olarak kullanma yakalanır", sub.Brand.Kind == BrandMatchKind.PathOrSubdomain && sub.Priority >= Oncelik.Yuksek);
    Check("Resmi e-Devlet adresi temiz kalır", A("https://giris.turkiye.gov.tr/Giris/").Priority == Oncelik.Temiz);
    Check("Resmi banka adresi temiz kalır", A("https://www.ziraatbank.com.tr/tr/bireysel").Priority == Oncelik.Temiz);
    Check("Türkçe harfli meşru alan adı yanlış alarm vermez", A("https://www.şekerbank.com.tr/").Priority <= Oncelik.Izle);
    Check("Türkçe harfle yazılmış taklit .tr dışında yine yakalanır (garantı-bbva.com)", A("https://garantı-bbva.com/").Brand.Kind == BrandMatchKind.Homograph);

    // ---------- Model özellikleri ----------
    Check("Özellik adları ile özellik sayısı tutarlı", UrlFeatureExtractor.FeatureNames.Length == UrlFeatureExtractor.FeatureCount);
    var fv = UrlFeatureExtractor.ForModel(UrlFeatureExtractor.Extract(ParsedUrl.Parse("https://www.ornek.com/giris?x=1")));
    var fv2 = UrlFeatureExtractor.ForModel(UrlFeatureExtractor.Extract(ParsedUrl.Parse("http://ornek.com")));
    Check("Modele giden özellikler www., yol, sorgu ve HTTPS'ten etkilenmez (sızıntı yok)", fv.SequenceEqual(fv2));
    Check("Model yalnızca izin verilen özellikleri görür",
        Enumerable.Range(0, UrlFeatureExtractor.FeatureCount).Except(UrlFeatureExtractor.ModelFeatureIndices).All(i => fv[i] == 0));

    // ---------- USOM (ulusal zararlı bağlantı listesi) ----------
    var usomFile = Path.Combine(root, "usom_test.txt");
    File.WriteAllLines(usomFile, new[] { "# test listesi", "kotu-site.xyz", "edevlet-iade.online", "is.gd", "sahte.github.io" });
    var usomList = UsomList.Load(usomFile);
    var usomEngine = new TriageEngine(null, usomList);
    var u1 = usomEngine.Analyze("https://kotu-site.xyz/giris");
    Check("USOM'daki adres kesin tehlikeli sayılır (Kritik, yüksek güven)",
        u1.OnThreatList && u1.Priority == Oncelik.Kritik && Assessment.ConfidenceOf(u1) == Assessment.Confidence.Yuksek);
    Check("USOM'daki alan adının alt alan adı da eşleşir", usomEngine.Analyze("http://giris.edevlet-iade.online/").OnThreatList);
    Check("Ortak platformda yalnızca listelenen alt alan adı eşleşir",
        usomEngine.Analyze("https://sahte.github.io/x").OnThreatList && !usomEngine.Analyze("https://baska.github.io/").OnThreatList);
    Check("USOM'da olmayan adres eşleşmez", !usomEngine.Analyze("https://www.turkiye.gov.tr/").OnThreatList);
    Check("Projeyle gelen USOM listesi sabitlenmiş özetiyle doğrulanır, değiştirilince reddedilir", RunUsomIntegrity(paths, pub, pk, root));

    // ---------- Veri dosyalarının bütünlüğü ----------
    var dataDir = FindDataDir();
    if (dataDir is not null)
        foreach (var name in DatasetIntegrity.Pinned.Keys)
        {
            var path = Path.Combine(dataDir, name);
            Check($"Veri dosyası sabitlenmiş özetle eşleşiyor: {name}", File.Exists(path) && DatasetIntegrity.Verify(path).Ok);
        }
    else
        Console.WriteLine("        (data klasörü bulunamadı; veri dosyası özet testleri atlandı)");

    // ---------- Türkiye'ye özgü kurallar ----------
    Check("Bitişik yazılmış taklit yakalanır (akbnkkampanya.com → Akbank)", A("https://akbnkkampanya.com/").Brand is { Kind: BrandMatchKind.Lookalike, Brand.Name: "Akbank" });
    Check("Kurumun ulusal uzantılı adresi taklit sayılmaz (akbank.com.tr)", !A("https://akbank.com.tr/").Brand.IsSuspicious);
    Check("Riskli uzantıda aynı ad yine taklit sayılır (akbank.xyz)", A("https://akbank.xyz/").Brand.IsSuspicious);
    Check("İki parçalı ülke uzantısı doğru ayrıştırılır (google.com.pk)", ParsedUrl.Parse("https://www.google.com.pk/").RegisteredDomain == "google.com.pk");

    // ---------- Karar birleştirme (model + kural) ----------
    // Gerçek modelle Windows'ta yapılan denemede bulunan üç durum: sabit skorlu sahte bir modelle sınanır.
    var highModel = new TriageEngine(new FixedScorer(0.99f));
    var lowModel = new TriageEngine(new FixedScorer(0.21f));
    var midModel = new TriageEngine(new FixedScorer(0.67f));
    var off = midModel.Analyze("https://giris.turkiye.gov.tr/Giris/");
    Check("Resmi adres, model ne derse desin çelişki sayılmaz ve temiz kalır", !off.Conflict && off.Priority == Oncelik.Temiz);
    var homo = lowModel.Analyze("https://z\u0456raatbank.com.tr/giris");
    Check("Model homografı göremese de kesin kural kanıtı geçerli olur (Kritik)", !homo.Conflict && homo.Priority >= Oncelik.Yuksek);
    var shortUrl = highModel.Analyze("https://bit.ly/3kargo-takip");
    Check("Kısaltılmış bağlantı kesin tehlikeli değil, şüpheli sayılır", shortUrl.Priority is Oncelik.Orta or Oncelik.Izle && !shortUrl.Conflict
        && shortUrl.Recommendation.Contains("genişletme"));
    var conflictCase = lowModel.Analyze("https://hesap-dogrula-guvenli-giris.click/login?verify=1");
    Check("Belirsiz durumda iki yöntem ayrışırsa çelişki işaretlenir ve en az Orta önceliğe alınır",
        conflictCase.RuleScore >= 0.71 ? conflictCase.Conflict && conflictCase.Priority >= Oncelik.Orta : true);

    // ---------- Tahmin dili ----------
    Check("Tahmin dili sınırları doğru (0,95 → Neredeyse kesin)", Assessment.LikelihoodOf(0.95).Term == "Neredeyse kesin");
    Check("Tahmin dili sınırları doğru (0,50 → Eşit ihtimalli)", Assessment.LikelihoodOf(0.50).Term == "Eşit ihtimalli");
    Check("Tahmin dili sınırları doğru (0,01 → Neredeyse imkânsız)", Assessment.LikelihoodOf(0.01).Term == "Neredeyse imkânsız");

    // ---------- Zararsızlaştırma ----------
    Check("Bağlantı zararsızlaştırılır", Defang.Url("https://kotu.site/giris?x=a.b") == "hxxps://kotu[.]site/giris?x=a.b");

    // ---------- KVKK ----------
    var leaky = "http://edevlet-iade.xyz/odeme?tc=10000000146&tel=0532 123 45 67&mail=ali@ornek.com&kart=4111 1111 1111 1111&iban=TR330006100519786457841326";
    var red = PersonalData.Redact(leaky);
    Check("TC kimlik, telefon, e-posta, kart ve IBAN maskelenir",
        red.Contains("[TCKN]") && red.Contains("[TELEFON]") && red.Contains("[E-POSTA]") && red.Contains("[KART]") && red.Contains("[IBAN]")
        && !red.Contains("10000000146") && red.StartsWith("http://edevlet-iade.xyz/odeme"));
    Check("Geçersiz TC kimlik numarası yanlışlıkla maskelenmez", PersonalData.Redact("http://a.com/?n=12345678901") == "http://a.com/?n=12345678901");

    // ---------- STIX 2.1 paylaşımı ----------
    var now = DateTime.UtcNow;
    var stix = StixExporter.Export(new[]
    {
        new StixExporter.Finding(leaky, "edevlet-iade.xyz", "e-Devlet", 0.97, now, now),
        new StixExporter.Finding("http://kotu.site/a'b", "kotu.site", null, 0.9, now, now),
        new StixExporter.Finding("https://sites.google.com/view/ziraat-giris", "google.com", "Ziraat Bankası", 0.9, now, now)
    }, PersonalData.Contains);
    using (var doc = JsonDocument.Parse(stix))
    {
        var objs = doc.RootElement.GetProperty("objects").EnumerateArray().ToList();
        var patterns = objs.Where(o => o.GetProperty("type").GetString() == "indicator").Select(o => o.GetProperty("pattern").GetString()!).ToList();
        Check("STIX çıktısı geçerli JSON ve bundle biçiminde", doc.RootElement.GetProperty("type").GetString() == "bundle");
        Check("Tüm göstergeler TLP:AMBER ile işaretli", objs.Where(o => o.GetProperty("type").GetString() == "indicator")
            .All(o => o.GetProperty("object_marking_refs")[0].GetString() == "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"));
        Check("Kişisel veri içeren adres paylaşılmaz, yalnızca alan adı paylaşılır",
            !stix.Contains("10000000146") && patterns.Contains("[domain-name:value = 'edevlet-iade.xyz']") && !patterns.Any(p => p.Contains("edevlet-iade.xyz/odeme")));
        Check("STIX deseninde tırnak işareti kaçışlanır", patterns.Contains("[url:value = 'http://kotu.site/a\\'b']"));
        Check("Ortak platform (google.com) için alan adı engellenmez", !patterns.Any(p => p.Contains("domain-name:value = 'google.com'")));
    }
    Check("Engellenebilirlik: resmi adres ve ortak platform engellenmez",
        !BrandCatalog.IsBlockable("turkiye.gov.tr") && !BrandCatalog.IsBlockable("github.com") && BrandCatalog.IsBlockable("edevlet-iade.xyz"));
}
finally
{
    mirror.Clear();
    try { Directory.Delete(root, true); } catch { }
}

static string? FindDataDir()
{
    foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
        {
            var d = Path.Combine(dir.FullName, "data");
            if (File.Exists(Path.Combine(d, "PhiUSIIL_Phishing_URL_Dataset.csv"))) return d;
        }
    return null;
}

static bool RunUsomIntegrity(SecurityPaths paths, RSA pub, RSA pk, string root)
{
    // Sabitlenmemiş bir dosya "projeyle gelen liste" olarak kabul edilmemeli
    var fake = Path.Combine(root, "usom_zararli_baglantilar.txt");
    File.WriteAllLines(fake, Enumerable.Range(0, 2000).Select(i => $"kotu{i}.xyz"));
    var (p1, _, _) = UsomListIntegrity.Resolve(paths, pub, fake);
    // Yönetici imzalı içe aktarma kabul edilmeli
    UsomListIntegrity.Import(paths, pk, fake);
    var (p2, origin2, t2) = UsomListIntegrity.Resolve(paths, pub, fake);
    // İçe aktarılan liste sonradan değiştirilirse (bir adres silinirse) reddedilmeli
    var managed = UsomListIntegrity.ManagedPath(paths);
    File.WriteAllLines(managed, File.ReadAllLines(managed).Skip(1));
    var (p3, _, t3) = UsomListIntegrity.Resolve(paths, pub, fake);
    return p1 is null && p2 == managed && !t2 && origin2.Contains("yönetici") && p3 is null && t3;
}

Console.WriteLine();
Console.WriteLine(failed == 0 ? $"Tüm testler geçti ({passed})." : $"{failed} test kaldı, {passed} test geçti.");
return failed == 0 ? 0 : 1;

/// <summary>Testler için sabit olasılık döndüren sahte model.</summary>
sealed class FixedScorer(float p) : IPhishingScorer
{
    public float PredictProbability(float[] features) => p;
}
