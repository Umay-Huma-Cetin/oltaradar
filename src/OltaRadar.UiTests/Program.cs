// OltaRadar arayüz duman testi: tüm pencerelerin XAML'i gerçekten yüklenir, her sekme seçilip yerleşimi hesaplanır.
// XAML hataları (eksik kaynak, geçersiz değer, şablon hatası) derlemede değil çalışırken ortaya çıktığı için bu test gereklidir.
// Pencereler ekranda gösterilmez; güvenlik klasörüne ve kayıtlara dokunulmaz.
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using OltaRadar.App;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var failed = 0;
        void Check(string name, Action action)
        {
            try { action(); Console.WriteLine($"GEÇTİ  {name}"); }
            catch (Exception ex) { failed++; Console.WriteLine($"KALDI  {name}: {ex.GetType().Name}: {ex.Message}"); }
        }

        var app = new OltaRadar.App.App();
        Check("Uygulama kaynakları (App.xaml) yüklenir", app.InitializeComponent);

        MainWindow? main = null;
        Check("Ana pencere XAML'i yüklenir", () => main = new MainWindow());
        Check("Ana pencerenin tüm sekmeleri ve şablonları düzenlenir", () => LayoutAllTabs(main!));

        Check("Yönetici paneli XAML'i yüklenir ve tüm sekmeleri düzenlenir", () =>
        {
            using var rsa = RSA.Create(2048);
            LayoutAllTabs(new AdminWindow(rsa, main!));
        });

        Check("Şifre penceresi oluşturulur ve düzenlenir", () => LayoutAllTabs(new PasswordDialog("Deneme", "Deneme mesajı", true, _ => null)));

        Console.WriteLine();
        Console.WriteLine(failed == 0 ? "Tüm arayüz testleri geçti." : $"{failed} arayüz testi kaldı.");
        return failed == 0 ? 0 : 1;
    }

    private static void LayoutAllTabs(Window window)
    {
        if (window.Content is not FrameworkElement root) throw new InvalidOperationException("Pencere içeriği boş.");
        Layout(root);
        foreach (var tabs in FindLogical<TabControl>(root))
            for (var i = 0; i < tabs.Items.Count; i++)
            {
                tabs.SelectedIndex = i;
                Layout(root);
            }
    }

    private static void Layout(FrameworkElement root)
    {
        root.Measure(new Size(1280, 820));
        root.Arrange(new Rect(0, 0, 1280, 820));
        root.UpdateLayout();
    }

    private static IEnumerable<T> FindLogical<T>(DependencyObject parent) where T : DependencyObject
    {
        foreach (var child in LogicalTreeHelper.GetChildren(parent).OfType<DependencyObject>())
        {
            if (child is T match) yield return match;
            foreach (var nested in FindLogical<T>(child)) yield return nested;
        }
    }
}
