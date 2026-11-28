namespace OltaRadar.Security;

/// <summary>
/// Güvenlik dosyalarının yerleri. Varsayılan konum Windows'ta C:\ProgramData\OltaRadar klasörüdür;
/// klasör gizli olarak işaretlenir ve kullanıcı arayüzünde hiçbir yerde gösterilmez.
/// </summary>
public sealed class SecurityPaths
{
    public string Root { get; }
    public string KeysDir => Path.Combine(Root, "keys");
    public string AuditDir => Path.Combine(Root, "audit");
    public string PublicKeyFile => Path.Combine(KeysDir, "audit_public.pem");
    public string PrivateKeyFile => Path.Combine(KeysDir, "audit_private.enc.pem");
    public string ChainHeadFile => Path.Combine(AuditDir, "chain.head");
    public string GuardStateFile => Path.Combine(Root, "guard.state");
    public string SettingsFile => Path.Combine(Root, "settings.json");

    public SecurityPaths(string? root = null)
    {
        Root = root ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OltaRadar");
    }

    public void EnsureCreated()
    {
        foreach (var dir in new[] { Root, KeysDir, AuditDir })
        {
            var info = Directory.CreateDirectory(dir);
            if (OperatingSystem.IsWindows())
            {
                try { info.Attributes |= FileAttributes.Hidden; } catch { /* yetki yoksa gizleme atlanır */ }
            }
        }
    }
}
