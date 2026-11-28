using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using OltaRadar.Security;

namespace OltaRadar.App;

public partial class App : Application
{
    public const string Version = "1.4.0";

    // Aynı anda iki kopya çalışırsa ikisi de kayıt zincirine yazmaya çalışır ve zincir bozulur.
    private static Mutex? _singleInstance;

    public static SecurityPaths Paths { get; } = new();
    public static AuditKeyStore Keys { get; } = new(Paths);
    public static AuditLogger? Audit { get; set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        _singleInstance = new Mutex(true, @"Local\OltaRadar.TekKopya", out var isFirst);
        if (!isFirst)
        {
            MessageBox.Show("OltaRadar zaten açık.", "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        // Beklenmeyen hatalar kullanıcıya teknik ayrıntı göstermeden kaydedilir.
        DispatcherUnhandledException += OnUiException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            Audit?.Write(AuditEventType.BeklenmeyenHata, ("hata", (args.ExceptionObject as Exception)?.ToString()));
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            Audit?.Write(AuditEventType.BeklenmeyenHata, ("hata", args.Exception.ToString()));
            args.SetObserved();
        };
        base.OnStartup(e);

        var window = new global::OltaRadar.App.MainWindow();
        MainWindow = window;
        window.Show();
    }

    private void OnUiException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Audit?.Write(AuditEventType.BeklenmeyenHata, ("hata", e.Exception.ToString()));
        MessageBox.Show("Beklenmeyen bir sorun oluştu. İşleminiz kaydedildi; uygulamayı kullanmaya devam edebilirsiniz.",
            "OltaRadar", MessageBoxButton.OK, MessageBoxImage.Warning);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Audit?.Write(AuditEventType.UygulamaKapandi);
        Audit?.Dispose();
        try { _singleInstance?.ReleaseMutex(); } catch { }
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
