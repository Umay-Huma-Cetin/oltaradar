using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using OltaRadar.Core;
using OltaRadar.ML;
using OltaRadar.Security;

namespace OltaRadar.App;

public partial class MainWindow : Window
{
    private static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");

    private TriageEngine _engine = new();
    private MlNetScorer? _scorer;
    private UsomList? _usom;
    private string _usomStatus = "USOM listesi yüklenmedi";
    private ModelReport? _report;
    private string _modelStatus = "Model yok, yalnızca kural motoru";
    private AppSettings _settings = new();
    private readonly ObservableCollection<RowVm> _rows = new();
    private List<string> _lastBatch = new();

    public MainWindow()
    {
        InitializeComponent();
        BatchGrid.ItemsSource = _rows;
    }

    // ================= Açılış =================

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        // 1) Anahtarların durumu: silinmiş veya değiştirilmişse uygulama çalışmaz.
        var state = App.Keys.CheckState();
        if (state is KeyState.KeysMissing or KeyState.KeyReplaced)
        {
            MessageBox.Show(this,
                "Güvenlik dosyaları silinmiş veya değiştirilmiş. Uygulama güvenli şekilde başlatılamıyor; lütfen yöneticinize başvurun.",
                "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Error);
            Close();
            return;
        }

        // 2) İlk kurulum: yönetici şifresi belirlenir. Kurulum sırasında açılan anahtar yalnızca
        //    ilk modeli onaylamak için kısa süre bellekte tutulur ve ardından silinir.
        RSA? setupKey = null;
        if (state == KeyState.NotInstalled)
        {
            setupKey = RunFirstTimeSetup();
            if (setupKey is null)
            {
                Close();
                return;
            }
        }

        try
        {
            App.Audit = new AuditLogger(App.Paths, App.Keys, App.Version);
            if (setupKey is not null)
                App.Audit.Write(AuditEventType.KurulumTamamlandi, ("anahtar_parmak_izi", AuditKeyStore.Fingerprint(setupKey)));
            App.Audit.Write(AuditEventType.UygulamaBasladi, ("isletim_sistemi", Environment.OSVersion.VersionString));

            // 3) Ayarlar yalnızca yönetici imzasıyla geçerlidir.
            using (var pub = App.Keys.LoadPublicKey())
            {
                var (settings, tampered) = AppSettings.Load(App.Paths, pub);
                _settings = settings;
                if (tampered)
                    App.Audit.Write(AuditEventType.AyarlarKurcalanmis, ("uygulanan_esik", settings.Threshold));
            }

            // 4) Model: yoksa uygulama içinde eğitilir; yalnızca yönetici onaylı model yüklenir.
            await EnsureModelTrained(setupKey);
        }
        finally
        {
            setupKey?.Dispose();
        }

        LoadModel();
        _engine.Threshold = _settings.Threshold;
        UrlBox.Focus();
    }

    private RSA? RunFirstTimeSetup()
    {
        RSA? key = null;
        var dlg = new PasswordDialog(
            "İlk kurulum",
            "Yönetici şifresi belirleyin. Bu şifre gizli kayıtları ve yönetici ayarlarını açar. " +
            "Şifre unutulursa kayıtlar okunamaz; güvenli bir yerde saklayın.\n\n" +
            $"En az {AuditKeyStore.MinPasswordLength} karakter; büyük harf, küçük harf, rakam ve özel karakter içermeli.",
            confirm: true,
            d =>
            {
                var problem = AuditKeyStore.ValidatePassword(d.Password);
                if (problem is not null) return problem;
                if (d.Password != d.Confirmation) return "Şifreler aynı değil.";
                App.Keys.Initialize(d.Password);
                key = App.Keys.TryUnlockPrivateKey(d.Password);
                return null;
            })
        { Owner = this };

        return dlg.ShowDialog() == true ? key : null;
    }

    /// <summary>
    /// Model yoksa ilk açılışta uygulamanın içinde eğitilir. Eğitimden önce veri setinin değiştirilmediği
    /// doğrulanır (veri zehirleme saldırısına karşı). İlk kurulumda model yönetici anahtarıyla onaylanır.
    /// </summary>
    private async Task EnsureModelTrained(RSA? setupKey)
    {
        var modelPath = Path.Combine(ProjectLocator.ModelsDir, ModelTrainer.ModelFileName);

        // İlk kurulumda klasörde hazır bir model varsa (ör. eğitim aracıyla önceden eğitilmiş), kurulumu yapan yönetici onaylar.
        if (File.Exists(modelPath) && setupKey is not null)
        {
            bool approved;
            using (var pub = App.Keys.LoadPublicKey())
                approved = ModelApproval.Check(App.Paths, pub, modelPath).Approved;
            if (!approved)
            {
                var sha = ModelApproval.Approve(App.Paths, setupKey, modelPath);
                App.Audit?.Write(AuditEventType.ModelOnaylandi, ("sha256", sha), ("onaylayan", "ilk kurulum (hazır model)"));
            }
            return;
        }
        if (File.Exists(modelPath) || !File.Exists(ProjectLocator.DataPath)) return;

        // Eğitimde ve dış doğrulamada kullanılan her veri dosyası sabitlenmiş özetiyle doğrulanır.
        var options = ModelTrainer.DefaultOptions();
        foreach (var file in new[] { options.DataPath, options.TurkeyDataPath, options.ExternalTestPath }.OfType<string>())
        {
            var (ok, sha) = DatasetIntegrity.Verify(file);
            if (!ok)
            {
                App.Audit?.Write(AuditEventType.VeriSetiDogrulanamadi, ("dosya", Path.GetFileName(file)),
                    ("beklenen", DatasetIntegrity.Pinned.GetValueOrDefault(Path.GetFileName(file)) ?? "bilinmiyor"), ("bulunan", sha));
                return;
            }
        }

        SetupOverlay.Visibility = Visibility.Visible;
        try
        {
            var progress = new Progress<string>(s => SetupStep.Text = s);
            var report = await Task.Run(() => ModelTrainer.Train(
                options, progress));

            App.Audit?.Write(AuditEventType.ModelEgitildi,
                ("dogruluk", report.Accuracy), ("auc", report.Auc), ("kesinlik", report.Precision),
                ("duyarlilik", report.Recall), ("sha256", report.ModelSha256));

            if (setupKey is not null)
            {
                var sha = ModelApproval.Approve(App.Paths, setupKey, modelPath);
                App.Audit?.Write(AuditEventType.ModelOnaylandi, ("sha256", sha), ("onaylayan", "ilk kurulum"));
            }
            else
            {
                // Kurulum daha önce yapılmış: yeni eğitilen model ancak yönetici şifresiyle onaylanabilir.
                SetupOverlay.Visibility = Visibility.Collapsed;
                using var key = AskAdminKey("Model onayı", "Koruma modeli yeniden hazırlandı. Kullanılabilmesi için yönetici şifresiyle onaylayın.");
                if (key is not null)
                {
                    var sha = ModelApproval.Approve(App.Paths, key, modelPath);
                    App.Audit?.Write(AuditEventType.ModelOnaylandi, ("sha256", sha), ("onaylayan", "açılışta yönetici"));
                }
            }
        }
        catch (Exception ex)
        {
            App.Audit?.Write(AuditEventType.BeklenmeyenHata, ("islem", "model eğitimi"), ("hata", ex.ToString()));
        }
        finally
        {
            SetupOverlay.Visibility = Visibility.Collapsed;
        }
    }

    /// <summary>Modeli yalnızca yönetici imzası geçerliyse yükler. İmza denetimi dosya yüklenmeden önce yapılır.</summary>
    private void LoadModel()
    {
        _scorer?.Dispose();
        _scorer = null;
        LoadUsomList();
        _engine = new TriageEngine(null, _usom) { Threshold = _settings.Threshold };
        ModelNeedsApproval = false;

        var modelPath = Path.Combine(ProjectLocator.ModelsDir, ModelTrainer.ModelFileName);
        _report = ModelReport.Load(Path.Combine(ProjectLocator.ModelsDir, ModelTrainer.ReportFileName));
        if (!File.Exists(modelPath))
        {
            _modelStatus = "Model yok; kural motoru kullanılıyor";
            RefreshStatus();
            return;
        }

        try
        {
            bool approved;
            string sha;
            using (var pub = App.Keys.LoadPublicKey())
                (approved, sha) = ModelApproval.Check(App.Paths, pub, modelPath);

            if (!approved)
            {
                ModelNeedsApproval = true;
                App.Audit?.Write(AuditEventType.ModelOnaysiz, ("sha256", sha), ("dosya", modelPath));
                _modelStatus = $"Model onaysız veya değiştirilmiş (SHA-256 {sha[..12]}…). Yüklenmedi; kural motoru kullanılıyor. " +
                               "Modeli siz eğittiyseniz aşağıdan onaylayın.";
                RefreshStatus();
                return;
            }

            _scorer = new MlNetScorer(modelPath);
            _engine = new TriageEngine(_scorer, _usom) { Threshold = _settings.Threshold };
            _modelStatus = $"Model yönetici imzasıyla doğrulandı · SHA-256 {sha[..12]}…" + (_report is null ? "" : $" · AUC {_report.Auc:F3}");
            App.Audit?.Write(AuditEventType.ModelDogrulandi, ("sha256", sha));
        }
        catch (Exception ex)
        {
            App.Audit?.Write(AuditEventType.BeklenmeyenHata, ("islem", "model yükleme"), ("hata", ex.Message));
            _modelStatus = "Model yüklenemedi; kural motoru kullanılıyor";
        }
        RefreshStatus();
    }

    /// <summary>
    /// USOM listesini yükler: önce yöneticinin imzaladığı güncel liste, yoksa projeyle gelen (özeti sabitlenmiş) liste.
    /// Listeden adres silinerek bir bağlantının "temiz" gösterilmesi bu doğrulamayla engellenir.
    /// </summary>
    private void LoadUsomList()
    {
        if (_usom is not null) return;
        try
        {
            using var pub = App.Keys.LoadPublicKey();
            var (path, origin, tampered) = UsomListIntegrity.Resolve(App.Paths, pub, ProjectLocator.UsomListPath);
            if (tampered)
                App.Audit?.Write(AuditEventType.ButunlukUyarisi, ("mesaj", "USOM listesi değiştirilmiş; imzası veya özeti geçersiz."));
            if (path is null)
            {
                _usomStatus = "USOM listesi bulunamadı veya doğrulanamadı";
                return;
            }
            _usom = UsomList.Load(path);
            _usomStatus = $"USOM listesi: {_usom.Count:N0} kayıt ({origin}) · {_usom.SnapshotInfo}";
        }
        catch (Exception ex)
        {
            App.Audit?.Write(AuditEventType.BeklenmeyenHata, ("islem", "USOM listesi"), ("hata", ex.Message));
            _usomStatus = "USOM listesi yüklenemedi";
        }
    }

    internal string UsomStatus => _usomStatus;

    internal void ImportUsomList(string sourcePath, RSA privateKey)
    {
        var sha = UsomListIntegrity.Import(App.Paths, privateKey, sourcePath);
        App.Audit?.Write(AuditEventType.UsomListesiGuncellendi, ("sha256", sha), ("kaynak", Path.GetFileName(sourcePath)));
        _usom = null;
        LoadModel();
    }

    private void RefreshStatus()
    {
        // Kullanıcıya teknik ayrıntı gösterilmez; yalnızca korumanın durumu.
        var full = _scorer is not null && (App.Audit?.Healthy ?? false);
        StatusDot.Fill = Ui.Brush(full ? "#22C55E" : "#EAB308");
        StatusText.Text = full ? "Koruma aktif" : "Koruma aktif (sınırlı)";
    }

    // ================= Gizli yönetici erişimi (Ctrl + Shift + Y) =================

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Y && Keyboard.Modifiers == (ModifierKeys.Control | ModifierKeys.Shift))
        {
            e.Handled = true;
            if (App.Audit is not null) OpenAdmin();
        }
    }

    private void OpenAdmin()
    {
        var key = AskAdminKey("Yönetici girişi", "Devam etmek için yönetici şifresini girin.");
        if (key is null) return;

        // Özel anahtar, diskteki ortak anahtarla aynı çiftten değilse kayıtlar başka bir anahtarla yazılıyor demektir.
        if (!App.Keys.PublicKeyMatches(key))
            App.Audit?.Write(AuditEventType.ButunlukUyarisi, ("mesaj", "Ortak anahtar dosyası yönetici anahtarıyla eşleşmiyor."));

        var admin = new AdminWindow(key, this) { Owner = this };
        admin.ShowDialog();
    }

    /// <summary>Yönetici şifresini kilitleme korumasıyla sorar; doğruysa özel anahtarı döndürür.</summary>
    private RSA? AskAdminKey(string title, string message)
    {
        var guard = new AdminGuard(App.Paths, App.Keys);
        if (guard.LockedUntilUtc is { } locked)
        {
            MessageBox.Show(this, $"Çok fazla hatalı deneme. Giriş {locked.ToLocalTime():HH:mm} saatine kadar kilitli.",
                "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Warning);
            return null;
        }

        RSA? key = null;
        var dlg = new PasswordDialog(title, message, confirm: false, d =>
        {
            var (outcome, k, remaining) = guard.TryLogin(d.Password);
            switch (outcome)
            {
                case LoginOutcome.Success:
                    key = k;
                    App.Audit?.Write(AuditEventType.YoneticiGirisi, ("islem", title));
                    return null;
                case LoginOutcome.WrongPassword:
                    App.Audit?.Write(AuditEventType.YoneticiGirisBasarisiz, ("islem", title), ("kalan_deneme", remaining));
                    return $"Şifre yanlış. Kalan deneme: {remaining}";
                default:
                    App.Audit?.Write(AuditEventType.YoneticiKilitlendi, ("kilit_bitis", guard.LockedUntilUtc?.ToLocalTime().ToString("HH:mm")));
                    return $"Çok fazla hatalı deneme. Giriş {guard.LockedUntilUtc?.ToLocalTime():HH:mm} saatine kadar kilitlendi.";
            }
        })
        { Owner = this };

        if (dlg.ShowDialog() == true) return key;
        key?.Dispose();
        return null;
    }

    // ---- Yönetici panelinin kullandığı işlemler (yalnızca açık özel anahtarla çağrılabilir) ----

    internal ModelReport? Report => _report;
    internal string ModelStatus => _modelStatus;
    internal bool ModelNeedsApproval { get; private set; }
    internal double Threshold => _engine.Threshold;

    internal void ApplyThreshold(double value, RSA privateKey)
    {
        var old = _engine.Threshold;
        _settings.Threshold = value;
        _settings.Save(App.Paths, privateKey);
        _engine.Threshold = value;
        App.Audit?.Write(AuditEventType.EsikDegisti, ("eski", old), ("yeni", value));
        if (_lastBatch.Count > 0) _ = RunBatch(_lastBatch, "eşik değişimi sonrası yeniden");
    }

    internal AnalysisResult Reanalyze(string url) => _engine.Analyze(url);

    internal void ApproveModel(RSA privateKey)
    {
        var modelPath = Path.Combine(ProjectLocator.ModelsDir, ModelTrainer.ModelFileName);
        if (!File.Exists(modelPath)) return;
        var sha = ModelApproval.Approve(App.Paths, privateKey, modelPath);
        App.Audit?.Write(AuditEventType.ModelOnaylandi, ("sha256", sha), ("onaylayan", "yönetici paneli"));
        LoadModel();
    }

    // ================= Tekil kontrol =================

    private void UrlBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) =>
        UrlPlaceholder.Visibility = string.IsNullOrEmpty(UrlBox.Text) ? Visibility.Visible : Visibility.Collapsed;

    private void UrlBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) AnalyzeSingle();
    }

    private void Analyze_Click(object sender, RoutedEventArgs e) => AnalyzeSingle();

    private void AnalyzeSingle()
    {
        if (!InputGuard.TryClean(UrlBox.Text, out var url, out var reason))
        {
            if (reason != "boş")
            {
                App.Audit?.Write(AuditEventType.GirdiReddedildi, ("neden", reason), ("uzunluk", UrlBox.Text.Length));
                MessageBox.Show(this, $"Bu girdi kontrol edilemiyor: {reason}.", "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            return;
        }

        var r = _engine.Analyze(url);
        App.Audit?.Write(AuditEventType.TekilAnaliz,
            // KVKK: bağlantıdaki kişisel veriler (TC kimlik no, telefon, e-posta, kart) kayda geçmeden maskelenir.
            ("baglanti", PersonalData.Redact(url)),
            ("kisisel_veri_maskelendi", PersonalData.Contains(url) ? "evet" : "hayır"),
            ("degerlendirme", Assessment.Statement(r)),
            ("sonuc", Ui.Verdict(r).Title),
            ("oncelik", r.PriorityText),
            ("risk", r.FinalScore.ToString("0.000", CultureInfo.InvariantCulture)),
            ("model", r.ModelScore?.ToString("0.000", CultureInfo.InvariantCulture) ?? "yok"),
            ("kural", r.RuleScore.ToString("0.000", CultureInfo.InvariantCulture)),
            ("celiski", r.Conflict ? "evet" : "hayır"),
            ("hedef", r.TargetText),
            ("alan_adi", r.Url.RegisteredDomain));
        ShowResult(r);
        RefreshStatus();
    }

    private void ShowResult(AnalysisResult r)
    {
        EmptyHint.Visibility = Visibility.Collapsed;
        ResultPanel.Visibility = Visibility.Visible;

        var v = Ui.Verdict(r);
        VerdictCard.Background = Ui.Brush(v.SoftHex);
        VerdictCard.BorderBrush = Ui.Brush(v.Hex);
        VerdictIcon.Background = Ui.Brush(v.Hex);
        VerdictSymbol.Text = v.Symbol;
        VerdictTitle.Text = v.Title;
        VerdictAction.Text = v.Action;
        AssessmentText.Text = "Değerlendirme: " + Assessment.Statement(r);
        ScoreText.Text = r.FinalScore.ToString("P0", Tr);
        ScoreText.Foreground = Ui.Brush(v.Hex);

        DomainText.Text = r.Url.IsValid ? r.Url.RegisteredDomain : "-";
        TargetText.Text = r.Brand.Brand is null ? "Yok"
            : r.Brand.Kind == BrandMatchKind.Official ? $"Yok (resmi {r.Brand.Brand.Name} adresi)"
            : r.Brand.Brand.Name;

        IndicatorList.ItemsSource = r.Indicators.Select(i => new IndicatorVm(i)).ToList();
    }

    // ================= Toplu kontrol =================

    private async void LoadFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Bağlantı listesi (*.txt;*.csv)|*.txt;*.csv" };
        if (dlg.ShowDialog(this) != true) return;

        var info = new FileInfo(dlg.FileName);
        if (info.Length > InputGuard.MaxFileBytes)
        {
            App.Audit?.Write(AuditEventType.GirdiReddedildi, ("neden", "dosya çok büyük"), ("dosya", info.Name), ("boyut", info.Length));
            MessageBox.Show(this, "Dosya çok büyük (en fazla 20 MB).", "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        await RunBatch(UrlListReader.Read(dlg.FileName), $"dosya: {info.Name} (SHA-256 {InputGuard.Sha256File(dlg.FileName)[..16]}…)");
    }

    private async void Paste_Click(object sender, RoutedEventArgs e)
    {
        if (!Clipboard.ContainsText()) return;
        var text = Clipboard.GetText();
        if (text.Length > InputGuard.MaxFileBytes)
        {
            App.Audit?.Write(AuditEventType.GirdiReddedildi, ("neden", "pano içeriği çok büyük"), ("uzunluk", text.Length));
            MessageBox.Show(this, "Panodaki metin çok büyük.", "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var lines = text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        await RunBatch(lines, "pano");
    }

    private async Task RunBatch(List<string> raw, string source)
    {
        if (raw.Count > InputGuard.MaxBatchSize * 2)
        {
            App.Audit?.Write(AuditEventType.GirdiReddedildi, ("neden", "liste çok uzun"), ("adet", raw.Count), ("kaynak", source));
            MessageBox.Show(this, $"Tek seferde en fazla {InputGuard.MaxBatchSize:N0} bağlantı kontrol edilebilir.", "OltaRadar",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var rejected = 0;
        var urls = new List<string>();
        foreach (var line in raw)
        {
            if (InputGuard.TryClean(line, out var clean, out _)) urls.Add(clean);
            else rejected++;
        }

        if (urls.Count > InputGuard.MaxBatchSize)
        {
            App.Audit?.Write(AuditEventType.GirdiReddedildi, ("neden", "liste çok uzun"), ("adet", urls.Count), ("kaynak", source));
            MessageBox.Show(this, $"Tek seferde en fazla {InputGuard.MaxBatchSize:N0} bağlantı kontrol edilebilir.", "OltaRadar",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        SetBatchBusy(true);
        try
        {
            _lastBatch = urls;
            var engine = _engine;
            var results = await Task.Run(() => engine.AnalyzeMany(urls));

            _rows.Clear();
            foreach (var r in results) _rows.Add(new RowVm(r));

            var danger = results.Count(r => Ui.Bucket(r) == 2);
            var suspicious = results.Count(r => Ui.Bucket(r) == 1);
            CountDanger.Text = danger.ToString();
            CountSuspicious.Text = suspicious.ToString();
            CountClean.Text = (results.Count - danger - suspicious).ToString();
            BatchInfo.Text = $"{results.Count} bağlantı kontrol edildi." + (rejected > 0 ? $" {rejected} geçersiz satır atlandı." : "");
            ExportButton.IsEnabled = results.Count > 0;

            // Toplu kontrolde her bağlantı yerine özet ve tehlikeli olanların listesi kaydedilir.
            App.Audit?.Write(AuditEventType.TopluAnaliz,
                ("kaynak", source),
                ("toplam", results.Count),
                ("tehlikeli", danger),
                ("supheli", suspicious),
                ("reddedilen", rejected),
                ("esik", engine.Threshold),
                ("tehlikeli_baglantilar", string.Join(" ; ", results.Where(r => Ui.Bucket(r) == 2).Take(200).Select(r => PersonalData.Redact(r.Url.Original)))));
            RefreshStatus();
        }
        finally
        {
            SetBatchBusy(false);
        }
    }

    private void SetBatchBusy(bool busy)
    {
        LoadButton.IsEnabled = PasteButton.IsEnabled = !busy;
        if (busy) BatchInfo.Text = "Kontrol ediliyor…";
        Cursor = busy ? Cursors.Wait : null;
    }

    private void BatchGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (BatchGrid.SelectedItem is not RowVm row) return;
        UrlBox.Text = row.Result.Url.Original;
        ShowResult(row.Result);
        Tabs.SelectedIndex = 0;
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_rows.Count == 0) return;
        var dlg = new SaveFileDialog { Filter = "CSV|*.csv", FileName = $"oltaradar_rapor_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (dlg.ShowDialog(this) != true) return;

        var sb = new StringBuilder();
        // Rapor bilgisayardan çıkabilir: bağlantılar zararsızlaştırılır (tıklanamaz) ve kişisel veriler maskelenir.
        sb.AppendLine("durum,degerlendirme,risk,taklit_edilen,gercek_alan_adi,ana_neden,oneri,baglanti_zararsizlastirilmis");
        foreach (var row in _rows)
        {
            var r = row.Result;
            sb.AppendLine(string.Join(',',
                InputGuard.CsvCell(row.VerdictText),
                InputGuard.CsvCell(Assessment.Statement(r)),
                r.FinalScore.ToString("0.000", CultureInfo.InvariantCulture),
                InputGuard.CsvCell(r.TargetText),
                InputGuard.CsvCell(r.Url.RegisteredDomain),
                InputGuard.CsvCell(r.TopReason),
                InputGuard.CsvCell(r.Recommendation),
                InputGuard.CsvCell(Defang.Url(PersonalData.Redact(r.Url.Original)))));
        }
        File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
        App.Audit?.Write(AuditEventType.RaporDisaAktarildi, ("dosya", dlg.FileName), ("adet", _rows.Count));
    }

    protected override void OnClosed(EventArgs e)
    {
        _scorer?.Dispose();
        base.OnClosed(e);
    }
}

internal sealed record VerdictInfo(string Title, string Action, string Symbol, string Hex, string SoftHex, string Short);

internal static class Ui
{
    public static SolidColorBrush Brush(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }

    /// <summary>0 = temiz, 1 = şüpheli, 2 = tehlikeli</summary>
    public static int Bucket(AnalysisResult r) =>
        r.Priority >= Oncelik.Yuksek && !r.Conflict ? 2 : r.Priority == Oncelik.Temiz ? 0 : 1;

    /// <summary>Teknik öncelik seviyesini kullanıcının anlayacağı bir karara çevirir.</summary>
    public static VerdictInfo Verdict(AnalysisResult r)
    {
        if (r.OnThreatList)
            return new("Tehlikeli bağlantı",
                "Bu adres USOM'un zararlı bağlantı listesinde kayıtlı. Açmayın ve hiçbir bilgi girmeyin.",
                "!", "#DC2626", "#2A1215", "TEHLİKELİ");

        if (r.Conflict)
            return new("Emin olamadık", "Bu bağlantıyı açmayın ve güvenlik ekibine iletin.", "?", "#D97706", "#2A2110", "EMİN DEĞİL");

        return r.Priority switch
        {
            Oncelik.Kritik or Oncelik.Yuksek => new("Tehlikeli bağlantı",
                r.Brand.Brand is not null && r.Brand.IsSuspicious
                    ? $"Açmayın. Bu adres {r.Brand.Brand.Name} değil; şifre, kart veya kimlik bilgisi girmeyin."
                    : "Açmayın. Şifre, kart veya kimlik bilgisi girmeyin.",
                "!", "#DC2626", "#2A1215", "TEHLİKELİ"),
            Oncelik.Orta => new("Şüpheli bağlantı",
                "Açmadan önce gönderen kişiyi veya kurumu başka bir yoldan doğrulayın.", "!", "#D97706", "#2A2110", "ŞÜPHELİ"),
            Oncelik.Izle => new("Dikkatli olun",
                "Belirgin bir tehlike yok ama bazı uyarı işaretleri var.", "i", "#2563EB", "#111D33", "DİKKAT"),
            _ => r.Brand.Kind == BrandMatchKind.Official
                ? new($"Resmi {r.Brand.Brand!.Name} adresi", "Bu adres kurumun bilinen resmi alan adına ait.", "✓", "#16A34A", "#0F2419", "TEMİZ")
                : new("Tehlike işareti bulunmadı", "Yine de kişisel bilgilerinizi yalnızca tanıdığınız sitelere girin.", "✓", "#16A34A", "#0F2419", "TEMİZ")
        };
    }

    public static SolidColorBrush SeverityBrush(Severity s) => s switch
    {
        Severity.Yuksek => Brush("#F87171"),
        Severity.Orta => Brush("#FACC15"),
        Severity.Dusuk => Brush("#60A5FA"),
        _ => Brush("#4ADE80")
    };
}

public sealed class IndicatorVm
{
    public IndicatorVm(Indicator i)
    {
        Title = i.Title;
        Explanation = i.Explanation;
        Brush = Ui.SeverityBrush(i.Severity);
    }

    public string Title { get; }
    public string Explanation { get; }
    public SolidColorBrush Brush { get; }
}

public sealed class RowVm
{
    public RowVm(AnalysisResult r)
    {
        Result = r;
        var v = Ui.Verdict(r);
        VerdictText = v.Short;
        PriorityBrush = Ui.Brush(v.Hex);
    }

    public AnalysisResult Result { get; }
    public string VerdictText { get; }
    public int PriorityRank => (int)Result.Priority;
    public SolidColorBrush PriorityBrush { get; }
    public double Risk => Result.FinalScore;
    public string RiskText => $"{Assessment.LikelihoodOf(Result.FinalScore).Term} ({Result.FinalScore.ToString("P0", CultureInfo.GetCultureInfo("tr-TR"))})";
    public string Target => Result.Brand.IsSuspicious ? Result.Brand.Brand!.Name : "";
    public string Reason => Result.TopReason;
    /// <summary>Tehlikeli ve şüpheli bağlantılar ekranda zararsızlaştırılmış gösterilir; kopyalansa bile çalışmaz.</summary>
    public string Url => Ui.Bucket(Result) > 0 ? Defang.Url(Result.Url.Original) : Result.Url.Original;
}
