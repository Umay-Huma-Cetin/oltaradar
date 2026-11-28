using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using OltaRadar.Core;
using OltaRadar.ML;
using OltaRadar.Security;

namespace OltaRadar.App;

/// <summary>
/// Yalnızca yönetici şifresiyle açılan panel: denetim kayıtları, model ayarları ve güvenlik.
/// Özel anahtar yalnızca bu pencere açıkken bellekte tutulur.
/// </summary>
public partial class AdminWindow : Window
{
    private static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");
    private const string AllTypes = "Tüm olaylar";

    private readonly RSA _privateKey;
    private readonly MainWindow _host;
    private double _appliedThreshold;
    private List<LogRow> _all = new();

    private ModelReport? _report => _host.Report;

    public AdminWindow(RSA privateKey, MainWindow host)
    {
        InitializeComponent();
        _privateKey = privateKey;
        _host = host;
        _appliedThreshold = host.Threshold;
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        SessionText.Text = $"{Environment.UserName} · {Environment.MachineName} · oturum {DateTime.Now:dd.MM.yyyy HH:mm}";

        TypeFilter.Items.Add(AllTypes);
        foreach (var t in Enum.GetValues<AuditEventType>()) TypeFilter.Items.Add(LogRow.TypeName(t));
        TypeFilter.SelectedIndex = 0;

        ThresholdSlider.Value = _appliedThreshold;
        ThresholdText.Text = _appliedThreshold.ToString("0.00", Tr);
        ShowReport();

        UsomStatusText.Text = _host.UsomStatus;
        PathsText.Text =
            $"Kayıt ve anahtar klasörü (gizli): {App.Paths.Root}\n" +
            $"Denetim kayıtları: {App.Paths.AuditDir}\n" +
            $"Anahtarlar: {App.Paths.KeysDir}";

        LoadLogs();
    }

    // ================= Kayıtlar =================

    private void LoadLogs()
    {
        var (events, verification) = AuditReader.ReadAll(App.Paths, _privateKey);
        _all = events.Select(e => new LogRow(e)).ToList();

        IntegrityBanner.Background = Ui.Brush(verification.Intact ? "#0F2419" : "#2A1215");
        IntegrityBanner.BorderBrush = Ui.Brush(verification.Intact ? "#16A34A" : "#DC2626");
        IntegritySymbol.Text = verification.Intact ? "✓" : "!";
        IntegritySymbol.Foreground = IntegrityBanner.BorderBrush;
        IntegrityText.Text = verification.Message;

        if (!verification.Intact)
            App.Audit?.Write(AuditEventType.ButunlukUyarisi, ("mesaj", verification.Message), ("kayit", verification.FirstBrokenSeq));

        ApplyFilter();
        BuildThreatSummary(events);
    }

    // ================= Tehdit özeti (kampanya görünümü) =================

    private List<StixExporter.Finding> _findings = new();

    /// <summary>
    /// Kayıtlardaki tehlikeli bağlantılar hedef aldıkları kuruma göre gruplanır.
    /// Analist tek tek bağlantılara değil, kampanyalara bakar: aynı kurumu hedefleyen kaç farklı alan adı, ne zamandan beri?
    /// </summary>
    private void BuildThreatSummary(List<AuditEvent> events)
    {
        var seen = new Dictionary<string, (DateTime First, DateTime Last)>(StringComparer.OrdinalIgnoreCase);
        void Add(string url, DateTime t)
        {
            url = url.Trim();
            if (url.Length == 0) return;
            seen[url] = seen.TryGetValue(url, out var r) ? (t < r.First ? t : r.First, t > r.Last ? t : r.Last) : (t, t);
        }

        foreach (var e in events)
        {
            if (e.Type == AuditEventType.TekilAnaliz
                && e.Data.TryGetValue("oncelik", out var p) && p is "KRİTİK" or "YÜKSEK"
                && e.Data.TryGetValue("baglanti", out var u))
                Add(u, e.TimestampUtc);
            else if (e.Type == AuditEventType.TopluAnaliz && e.Data.TryGetValue("tehlikeli_baglantilar", out var list))
                foreach (var item in list.Split(" ; ", StringSplitOptions.RemoveEmptyEntries))
                    Add(item, e.TimestampUtc);
        }

        _findings = seen.Select(kv =>
        {
            var r = _host.Reanalyze(kv.Key);
            var target = r.Brand.IsSuspicious ? r.Brand.Brand!.Name : null;
            return new StixExporter.Finding(kv.Key, r.Url.RegisteredDomain, target, r.FinalScore, kv.Value.First, kv.Value.Last);
        }).ToList();

        var groups = _findings
            .GroupBy(f => f.TargetBrand ?? "Kurum taklidi yok")
            .Select(g => new ThreatRow(
                g.Key,
                g.Count(),
                g.Select(f => f.RegisteredDomain).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                g.Min(f => f.FirstSeenUtc).ToLocalTime().ToString("dd.MM.yyyy HH:mm"),
                g.Max(f => f.LastSeenUtc).ToLocalTime().ToString("dd.MM.yyyy HH:mm"),
                string.Join(", ", g.Select(f => Defang.Domain(f.RegisteredDomain)).Distinct().Take(8))))
            .OrderByDescending(r => r.DomainCount).ThenByDescending(r => r.UrlCount)
            .ToList();

        ThreatGrid.ItemsSource = groups;
        ThreatInfo.Text = _findings.Count == 0
            ? "Henüz tehlikeli bağlantı kaydı yok."
            : $"{_findings.Count} tehlikeli bağlantı · {_findings.Select(f => f.RegisteredDomain).Distinct().Count()} alan adı · {groups.Count(g => g.Target != "Kurum taklidi yok")} kurum hedef alınmış";
    }

    private void ExportStix_Click(object sender, RoutedEventArgs e)
    {
        if (_findings.Count == 0) return;
        var dlg = new SaveFileDialog { Filter = "STIX 2.1 (JSON)|*.json", FileName = $"oltaradar_stix_TLP-AMBER_{DateTime.Now:yyyyMMdd_HHmm}.json" };
        if (dlg.ShowDialog(this) != true) return;

        File.WriteAllText(dlg.FileName, StixExporter.Export(_findings, PersonalData.Contains, StixExporter.Tlp.Amber), new UTF8Encoding(false));
        App.Audit?.Write(AuditEventType.TehditPaylasildi, ("bicim", "STIX 2.1"), ("tlp", "AMBER"), ("gosterge", _findings.Count), ("dosya", dlg.FileName));
        MessageBox.Show(this, "Tehdit göstergeleri STIX 2.1 biçiminde kaydedildi.\n\nTLP:AMBER: yalnızca kurum içinde ve bilmesi gerekenlerle paylaşın.",
            "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ExportBlocklist_Click(object sender, RoutedEventArgs e)
    {
        if (_findings.Count == 0) return;
        var dlg = new SaveFileDialog { Filter = "Metin|*.txt", FileName = $"oltaradar_engelleme_{DateTime.Now:yyyyMMdd_HHmm}.txt" };
        if (dlg.ShowDialog(this) != true) return;

        // Ortak platformlar (Google, GitHub...) ve kurumların resmi adresleri listeye alınmaz; engellenirse tüm hizmet kesilir.
        var all = _findings.Select(f => f.RegisteredDomain).Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var domains = all.Where(BrandCatalog.IsBlockable).OrderBy(d => d).ToList();
        var skipped = all.Except(domains, StringComparer.OrdinalIgnoreCase).ToList();
        var text = $"# OltaRadar engelleme listesi · {DateTime.Now:dd.MM.yyyy HH:mm} · TLP:AMBER\n# Güvenlik duvarı / DNS filtresi için kayıtlı alan adları\n"
                   + string.Join("\n", domains) + "\n"
                   + (skipped.Count > 0 ? $"\n# Engellenmedi (ortak platform veya resmi adres; tam adres bazında ele alın): {string.Join(", ", skipped)}\n" : "");
        File.WriteAllText(dlg.FileName, text, new UTF8Encoding(false));
        App.Audit?.Write(AuditEventType.TehditPaylasildi, ("bicim", "engelleme listesi"), ("alan_adi", domains.Count), ("atlanan_ortak_platform", skipped.Count), ("dosya", dlg.FileName));
    }

    private void Filter_Changed(object sender, RoutedEventArgs e) => ApplyFilter();

    private void ApplyFilter()
    {
        if (LogGrid is null) return;
        IEnumerable<LogRow> rows = _all;
        if (TypeFilter.SelectedItem is string type && type != AllTypes)
            rows = rows.Where(r => r.TypeText == type);
        var q = SearchBox.Text.Trim();
        if (q.Length > 0)
            rows = rows.Where(r => r.User.Contains(q, StringComparison.OrdinalIgnoreCase)
                                || r.Machine.Contains(q, StringComparison.OrdinalIgnoreCase)
                                || r.Summary.Contains(q, StringComparison.OrdinalIgnoreCase));
        LogGrid.ItemsSource = rows.ToList();
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => LoadLogs();

    private void LogGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (LogGrid.SelectedItem is not LogRow r) return;
        var sb = new StringBuilder();
        sb.AppendLine($"#{r.Seq}  {r.LocalTime}  {r.TypeText}  ·  {r.User} @ {r.Machine}  ·  sürüm {r.Event.AppVersion}");
        foreach (var kv in r.Event.Data) sb.AppendLine($"{kv.Key}: {kv.Value}");
        DetailText.Text = sb.ToString();
    }

    private void ExportLogs_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Filter = "CSV|*.csv", FileName = $"oltaradar_denetim_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (dlg.ShowDialog(this) != true) return;

        var sb = new StringBuilder();
        sb.AppendLine("sira,zaman,olay,kullanici,bilgisayar,surum,ayrinti");
        foreach (var r in (IEnumerable<LogRow>)LogGrid.ItemsSource)
            sb.AppendLine(string.Join(',', r.Seq, InputGuard.CsvCell(r.LocalTime), InputGuard.CsvCell(r.TypeText),
                InputGuard.CsvCell(r.User), InputGuard.CsvCell(r.Machine), InputGuard.CsvCell(r.Event.AppVersion), InputGuard.CsvCell(r.Summary)));
        File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));

        App.Audit?.Write(AuditEventType.KayitlarDisaAktarildi, ("dosya", dlg.FileName), ("adet", ((IEnumerable<LogRow>)LogGrid.ItemsSource).Count()));
        MessageBox.Show(this, "Kayıtlar dışa aktarıldı. Bu dosya şifresizdir; güvenli bir yerde saklayın.", "OltaRadar",
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    // ================= Model ve eşik =================

    private void ThresholdSlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (ThresholdText is null) return;
        var t = Math.Round(e.NewValue, 2);
        ThresholdText.Text = t.ToString("0.00", Tr);
        SaveThresholdButton.IsEnabled = Math.Abs(t - _appliedThreshold) > 0.001;
        UpdateTradeOff(t);
    }

    private void SaveThreshold_Click(object sender, RoutedEventArgs e)
    {
        var t = Math.Round(ThresholdSlider.Value, 2);
        _host.ApplyThreshold(t, _privateKey);
        _appliedThreshold = t;
        SaveThresholdButton.IsEnabled = false;
        LoadLogs();
    }

    private void UpdateTradeOff(double t)
    {
        var row = _report?.Nearest(t);
        if (row is null) return;
        TradeRecall.Text = row.Recall.ToString("P1", Tr);
        TradeFalseAlarm.Text = row.FalseAlarmsPer1000.ToString("0.0", Tr);
        TradeMissed.Text = row.MissedPer1000.ToString("0.0", Tr);
    }

    private void ApproveModel_Click(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(this,
            "Bu modeli onaylamak, uygulamanın onu kullanmasına izin verir. Modeli siz eğitmediyseniz onaylamayın.\n\nOnaylıyor musunuz?",
            "OltaRadar", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        _host.ApproveModel(_privateKey);
        ShowReport();
        LoadLogs();
    }

    private void ShowReport()
    {
        ModelStatusText.Text = _host.ModelStatus;
        ApproveModelButton.Visibility = _host.ModelNeedsApproval ? Visibility.Visible : Visibility.Collapsed;
        if (_report is null) return;

        MetricsText.Text =
            $"Veri seti        : {_report.Dataset}\n" +
            $"Eğitim tarihi    : {_report.TrainedAt:dd.MM.yyyy HH:mm}\n" +
            $"Eğitim / test    : {_report.TrainCount.ToString("N0", Tr)} / {_report.TestCount.ToString("N0", Tr)}\n" +
            $"Oltalama / meşru : {_report.PhishingCount.ToString("N0", Tr)} / {_report.LegitimateCount.ToString("N0", Tr)}\n" +
            $"Doğruluk         : {_report.Accuracy.ToString("P2", Tr)}\n" +
            $"AUC              : {_report.Auc.ToString("F4", Tr)}\n" +
            $"Kesinlik         : {_report.Precision.ToString("P2", Tr)}\n" +
            $"Duyarlılık       : {_report.Recall.ToString("P2", Tr)}\n" +
            $"F1               : {_report.F1.ToString("P2", Tr)}\n" +
            $"Karışıklık (0,5) : DP {_report.TruePositive}  YN {_report.FalseNegative}  YP {_report.FalsePositive}  DN {_report.TrueNegative}\n" +
            $"Kaynağa göre     : PhiUSIIL {_report.PhiUsiilTestAccuracy.ToString("P1", Tr)} · Türkiye {_report.TurkeyTestAccuracy.ToString("P1", Tr)}" +
            (_report.External.Count == 0 ? "" :
                "\n\nKİLİTLİ DIŞ DOĞRULAMA (eğitimde hiç kullanılmadı)\n" + string.Join("\n", _report.External.Select(x =>
                    $"{x.Description}: {(x.IsMalicious ? "yakalanan" : "yanlış alarm")} {x.Rate.ToString("P1", Tr)} (n={x.Count.ToString("N0", Tr)})")));

        var max = _report.TopFeatures.Count == 0 ? 1 : Math.Max(1e-9, _report.TopFeatures.Max(f => f.AucDrop));
        FeatureList.ItemsSource = _report.TopFeatures
            .Select(f => new { f.Name, BarWidth = Math.Max(4, 260 * Math.Max(0, f.AucDrop) / max) })
            .ToList();

        UpdateTradeOff(_appliedThreshold);
    }

    // ================= Güvenlik =================

    private void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        var guard = new AdminGuard(App.Paths, App.Keys);
        var current = new PasswordDialog("Mevcut şifre", "Önce mevcut yönetici şifresini girin.", confirm: false, d =>
        {
            var (outcome, k, remaining) = guard.TryLogin(d.Password);
            if (outcome == LoginOutcome.Success) return ReleaseKey(k!);
            App.Audit?.Write(outcome == LoginOutcome.LockedOut ? AuditEventType.YoneticiKilitlendi : AuditEventType.YoneticiGirisBasarisiz,
                ("islem", "şifre değişimi"));
            return outcome == LoginOutcome.LockedOut ? "Çok fazla hatalı deneme; giriş kilitlendi." : $"Şifre yanlış. Kalan deneme: {remaining}";
        })
        { Owner = this };
        if (current.ShowDialog() != true) return;
        var oldPassword = current.Password;

        var next = new PasswordDialog("Yeni şifre", $"En az {AuditKeyStore.MinPasswordLength} karakter; büyük harf, küçük harf, rakam ve özel karakter içermeli.", confirm: true, d =>
        {
            var problem = AuditKeyStore.ValidatePassword(d.Password);
            if (problem is not null) return problem;
            if (d.Password != d.Confirmation) return "Şifreler aynı değil.";
            return App.Keys.ChangePassword(oldPassword, d.Password) ? null : "Şifre değiştirilemedi.";
        })
        { Owner = this };

        if (next.ShowDialog() == true)
        {
            App.Audit?.Write(AuditEventType.YoneticiSifresiDegisti);
            MessageBox.Show(this, "Yönetici şifresi değiştirildi.", "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        static string? ReleaseKey(RSA k) { k.Dispose(); return null; }
    }

    private void ImportUsom_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "USOM listesi (*.txt)|*.txt", Title = "Güncel USOM zararlı bağlantı listesini seçin" };
        if (dlg.ShowDialog(this) != true) return;

        // Basit doğrulama: liste boş ya da biçimsiz olmamalı; kaynak dosyası 50 MB'ı aşmamalı.
        var info = new FileInfo(dlg.FileName);
        var entries = info.Length <= 50L * 1024 * 1024
            ? File.ReadLines(dlg.FileName).Count(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('#'))
            : 0;
        if (entries < 1000)
        {
            MessageBox.Show(this, "Dosya geçerli bir USOM listesi gibi görünmüyor (en az 1.000 kayıt ve en fazla 50 MB olmalı).",
                "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _host.ImportUsomList(dlg.FileName, _privateKey);
        UsomStatusText.Text = _host.UsomStatus;
        LoadLogs();
        MessageBox.Show(this, $"USOM listesi güncellendi ve yönetici anahtarıyla imzalandı ({entries:N0} kayıt).",
            "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    protected override void OnClosed(EventArgs e)
    {
        _privateKey.Dispose();
        base.OnClosed(e);
    }
}

public sealed record ThreatRow(string Target, int UrlCount, int DomainCount, string FirstSeen, string LastSeen, string Domains);

public sealed class LogRow
{
    public LogRow(AuditEvent e) => Event = e;

    public AuditEvent Event { get; }
    public long Seq => Event.Seq;
    public string LocalTime => Event.TimestampUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
    public string TypeText => TypeName(Event.Type);
    public string User => Event.User;
    public string Machine => Event.Machine;
    public string Summary => Event.Summary;

    public static string TypeName(AuditEventType t) => t switch
    {
        AuditEventType.UygulamaBasladi => "Uygulama açıldı",
        AuditEventType.UygulamaKapandi => "Uygulama kapandı",
        AuditEventType.ModelDogrulandi => "Model doğrulandı",
        AuditEventType.ModelEgitildi => "Model eğitildi",
        AuditEventType.ModelButunlukHatasi => "MODEL BÜTÜNLÜK HATASI",
        AuditEventType.TekilAnaliz => "Bağlantı kontrolü",
        AuditEventType.TopluAnaliz => "Toplu kontrol",
        AuditEventType.GirdiReddedildi => "Girdi reddedildi",
        AuditEventType.RaporDisaAktarildi => "Rapor kaydedildi",
        AuditEventType.YoneticiGirisi => "Yönetici girişi",
        AuditEventType.YoneticiGirisBasarisiz => "Hatalı yönetici şifresi",
        AuditEventType.YoneticiKilitlendi => "YÖNETİCİ GİRİŞİ KİLİTLENDİ",
        AuditEventType.EsikDegisti => "Eşik değiştirildi",
        AuditEventType.KayitlarDisaAktarildi => "Kayıtlar dışa aktarıldı",
        AuditEventType.YoneticiSifresiDegisti => "Yönetici şifresi değişti",
        AuditEventType.ButunlukUyarisi => "KAYIT BÜTÜNLÜK UYARISI",
        AuditEventType.BeklenmeyenHata => "Beklenmeyen hata",
        AuditEventType.KurulumTamamlandi => "İlk kurulum",
        AuditEventType.ModelOnaylandi => "Model onaylandı",
        AuditEventType.ModelOnaysiz => "MODEL ONAYSIZ / DEĞİŞTİRİLMİŞ",
        AuditEventType.AyarlarKurcalanmis => "AYAR DOSYASI KURCALANMIŞ",
        AuditEventType.KayitYazilamadi => "KAYIT YAZILAMADI",
        AuditEventType.VeriSetiDogrulanamadi => "VERİ SETİ DEĞİŞTİRİLMİŞ",
        AuditEventType.TehditPaylasildi => "Tehdit bilgisi paylaşıldı",
        AuditEventType.UsomListesiGuncellendi => "USOM listesi güncellendi",
        _ => t.ToString()
    };
}
