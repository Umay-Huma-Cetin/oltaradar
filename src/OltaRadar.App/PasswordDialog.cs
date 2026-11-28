using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace OltaRadar.App;

/// <summary>Yönetici şifresi ilk kurulumu, girişi ve değişimi için kullanılan sade pencere.</summary>
public sealed class PasswordDialog : Window
{
    private readonly PasswordBox _first = new();
    private readonly PasswordBox? _second;
    private readonly TextBlock _error = new();

    public string Password => _first.Password;
    public string? Confirmation => _second?.Password;

    /// <param name="validate">Girilen şifre(ler) için hata mesajı döndürür; null dönerse pencere kapanır.</param>
    public PasswordDialog(string title, string message, bool confirm, Func<PasswordDialog, string?> validate)
    {
        Title = title;
        Width = 440;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = (Brush)Application.Current.Resources["Bg"];
        Foreground = (Brush)Application.Current.Resources["Text"];
        FontFamily = new FontFamily("Segoe UI");

        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6) });
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, Foreground = (Brush)Application.Current.Resources["Muted"], Margin = new Thickness(0, 0, 0, 14) });

        ApplyBoxStyle(_first);
        panel.Children.Add(_first);

        if (confirm)
        {
            _second = new PasswordBox();
            ApplyBoxStyle(_second);
            _second.Margin = new Thickness(0, 8, 0, 0);
            panel.Children.Add(new TextBlock { Text = "Şifreyi tekrar girin", FontSize = 12, Foreground = (Brush)Application.Current.Resources["Muted"], Margin = new Thickness(0, 10, 0, 0) });
            panel.Children.Add(_second);
        }

        _error.Foreground = new SolidColorBrush(Color.FromRgb(0xF8, 0x71, 0x71));
        _error.TextWrapping = TextWrapping.Wrap;
        _error.Margin = new Thickness(0, 10, 0, 0);
        panel.Children.Add(_error);

        var ok = new Button { Content = "Devam", Style = (System.Windows.Style)Application.Current.Resources["PrimaryButton"], Margin = new Thickness(0, 14, 0, 0), HorizontalAlignment = HorizontalAlignment.Right, IsDefault = true };
        ok.Click += (_, _) =>
        {
            var problem = validate(this);
            if (problem is null) { DialogResult = true; return; }
            _error.Text = problem;
            _first.Clear();
            _second?.Clear();
            _first.Focus();
        };
        panel.Children.Add(ok);

        Content = panel;
        Loaded += (_, _) => _first.Focus();
        PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) DialogResult = false; };
    }

    private static void ApplyBoxStyle(PasswordBox box)
    {
        box.Background = (Brush)Application.Current.Resources["PanelAlt"];
        box.Foreground = (Brush)Application.Current.Resources["Text"];
        box.BorderBrush = (Brush)Application.Current.Resources["Line"];
        box.Padding = new Thickness(10, 8, 10, 8);
        box.FontSize = 14;
    }
}
