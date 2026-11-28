namespace OltaRadar.Core;

public enum Severity { Bilgi = 0, Dusuk = 1, Orta = 2, Yuksek = 3 }

/// <summary>Analiste gösterilen tek bir gerekçe: ne bulundu ve neden önemli.</summary>
public sealed record Indicator(string Title, string Explanation, Severity Severity, double Weight);

/// <summary>
/// Kural tabanlı kanıt motoru. Modelin verdiği olasılıktan bağımsız olarak çalışır;
/// iki bakış açısı birbirini tutmadığında sistem bunu analiste "çelişki" olarak bildirir.
/// </summary>
public static class RiskExplainer
{
    public static (List<Indicator> Indicators, double RuleScore) Explain(ParsedUrl url, float[] f, BrandMatch brand)
    {
        var list = new List<Indicator>();
        if (!url.IsValid)
        {
            list.Add(new("Geçersiz bağlantı", "Metin bir bağlantı olarak çözümlenemedi.", Severity.Bilgi, 0));
            return (list, 0);
        }

        void Add(string t, string e, Severity s, double w) => list.Add(new(t, e, s, w));

        if (brand.Kind == BrandMatchKind.Official)
            Add($"Resmi alan adı: {brand.Brand!.Name}", $"Bağlantı {brand.Brand.Name} kurumunun bilinen resmi alan adına ait.", Severity.Bilgi, -2.5);

        if (brand.Kind == BrandMatchKind.HostImpersonation)
            Add($"Kurum taklidi: {brand.Brand!.Name}",
                $"Alan adında \"{brand.Brand.Name}\" geçiyor ancak kayıtlı alan adı ({url.RegisteredDomain}) kurumun resmi adreslerinden biri değil.",
                Severity.Yuksek, 2.2);

        if (brand.Kind == BrandMatchKind.PathOrSubdomain)
            Add($"Kurum adı yanlış yerde: {brand.Brand!.Name}",
                $"Kurum adı alt alan adında veya yolda geçiyor; asıl alan adı {url.RegisteredDomain}. Bu yöntem, adresi ilk bakışta resmi göstermek için kullanılır.",
                Severity.Yuksek, 1.8);

        if (brand.Kind == BrandMatchKind.Lookalike)
            Add($"Benzer yazım: {brand.Brand!.Name}",
                "Alan adı, kurum adına bir harf farkla ya da harf yerine rakam kullanılarak benzetilmiş.",
                Severity.Yuksek, 2.0);

        if (brand.Kind == BrandMatchKind.Homograph)
            Add($"Sahte harflerle yazılmış adres: {brand.Brand!.Name}",
                $"Adres ekranda {brand.Brand.Name} gibi görünüyor ama bazı harfleri başka alfabeden (ör. Kiril). Gerçek adres: {url.Host}",
                Severity.Yuksek, 3.0);

        if (ObfuscatedIp(url.Original))
            Add("Gizlenmiş IP adresi", "IP adresi sayı veya onaltılık biçime çevrilerek gizlenmiş (ör. http://3232235777). Meşru sitelerde görülmez.", Severity.Yuksek, 2.2);
        else if (f[12] > 0) Add("IP adresi kullanılıyor", "Meşru kurumlar kullanıcıya nadiren çıplak IP adresi gönderir.", Severity.Yuksek, 1.6);
        if (f[14] > 0)
        {
            var unicodeHost = Homoglyph.ToUnicode(url.Host);
            var onlyTurkish = unicodeHost.Where(c => c > 127).All(c => "ıışğüöçâîûİŞĞÜÖÇ".Contains(c));
            if (brand.Kind == BrandMatchKind.Homograph || Homoglyph.IsMixedScript(url.Host))
                Add("Punycode / Unicode alan adı", "Latin harflere benzeyen farklı alfabelerden karakterler içeriyor (homograf saldırısı).", Severity.Yuksek, 1.6);
            else if (onlyTurkish)
                Add("Türkçe karakterli alan adı", "Tek başına şüpheli değildir; Türkiye'de meşru kullanımı yaygındır.", Severity.Bilgi, 0.2);
            else
                Add("Latin dışı alan adı", "Alan adı tamamen başka bir alfabeyle yazılmış.", Severity.Orta, 0.8);
        }
        if (f[10] > 0) Add("@ işareti", "Tarayıcı @ işaretinden önceki kısmı yok sayar; görünen adres ile gidilen adres farklı olabilir.", Severity.Yuksek, 1.5);
        if (f[30] > 0) Add("Dosya indirme bağlantısı", "Bağlantı doğrudan çalıştırılabilir veya arşiv dosyasına gidiyor.", Severity.Yuksek, 1.5);
        if (f[25] > 0) Add("Kısaltılmış bağlantı", "Gerçek hedef gizli; açılmadan önce genişletilip ayrıca incelenmeli.", Severity.Orta, 0.8);
        if (f[26] > 0) Add($"Riskli uzantı: .{url.Tld}", "Bu uzantı ucuz ve kötüye kullanım oranı yüksek alan adları arasında.", Severity.Orta, 0.9);
        if (f[31] > 0) Add("İç içe bağlantı", "Yol veya sorgu içinde ikinci bir adres var; yönlendirme zinciri olabilir.", Severity.Orta, 0.8);
        if (f[15] > 0) Add($"Standart dışı port: {url.Port}", "Web siteleri genellikle 80 veya 443 numaralı portları kullanır.", Severity.Orta, 0.7);
        if (f[21] >= 2) Add($"{f[21]:0} şüpheli kelime", "Giriş, doğrulama, şifre, ödeme gibi aciliyet ve kimlik bilgisi isteyen kelimeler bir arada.", Severity.Orta, 0.35 * Math.Min(f[21], 4));
        else if (f[21] == 1) Add("Şüpheli kelime", "Bağlantıda kimlik bilgisi veya işlem isteyen bir kelime geçiyor.", Severity.Dusuk, 0.3);
        if (f[5] >= 3) Add($"{f[5]:0} katmanlı alt alan adı", "Uzun alt alan adı zincirleri asıl alan adını gizlemek için kullanılır.", Severity.Orta, 0.7);
        if (f[6] >= 2) Add("Alan adında çok sayıda tire", "Örnek: guvenli-giris-hesap-dogrula.com gibi yapay birleşimler.", Severity.Dusuk, 0.5);
        if (f[0] >= 100) Add($"Çok uzun bağlantı ({f[0]:0} karakter)", "Uzunluk, adresin şüpheli kısmını ekranın dışına itmek için kullanılabilir.", Severity.Dusuk, 0.4);
        if (f[19] >= 3.8f && !url.IsIpAddress) Add("Rastgele görünen alan adı", "Alan adı karakter dağılımı otomatik üretilmiş adreslere benziyor.", Severity.Dusuk, 0.5);
        if (f[18] >= 3) Add("Yoğun karakter kodlama", "Yüzde kodlaması, adresin okunmasını zorlaştırmak için kullanılabilir.", Severity.Dusuk, 0.4);
        if (f[13] == 0) Add("Şifrelenmemiş bağlantı (HTTP)", "Tek başına kanıt değildir ama giriş sayfaları için olağan dışıdır.", Severity.Dusuk, 0.3);
        if (f[13] > 0 && brand.IsSuspicious)
            Add("HTTPS güven göstergesi değildir", "Kilit simgesi yalnızca bağlantının şifreli olduğunu gösterir; sitenin kime ait olduğunu göstermez.", Severity.Bilgi, 0);

        if (Homoglyph.IsMixedScript(url.Host) && brand.Kind != BrandMatchKind.Homograph)
            Add("Karışık alfabe", "Alan adında Latin harfleriyle birlikte başka alfabeden harfler var.", Severity.Orta, 1.0);

        // Ağırlıkların toplamı lojistik fonksiyonla 0-1 arasına taşınır.
        var sum = list.Sum(i => i.Weight);
        var ruleScore = 1.0 / (1.0 + Math.Exp(-(sum - 1.5) * 1.6));

        list.Sort((a, b) => b.Severity.CompareTo(a.Severity) != 0 ? b.Severity.CompareTo(a.Severity) : b.Weight.CompareTo(a.Weight));
        return (list, ruleScore);
    }

    /// <summary>Ondalık (3232235777), onaltılık (0xC0A80101) veya sekizlik (0300.0250.1.1) yazılmış IP adresleri.</summary>
    private static bool ObfuscatedIp(string original)
    {
        var s = original.Trim();
        var i = s.IndexOf("://", StringComparison.Ordinal);
        if (i >= 0) s = s[(i + 3)..];
        var at = s.IndexOf('@');
        var slash = s.IndexOfAny(new[] { '/', '?', '#' });
        if (at >= 0 && (slash < 0 || at < slash)) s = s[(at + 1)..];
        var end = s.IndexOfAny(new[] { '/', '?', '#', ':' });
        var host = (end >= 0 ? s[..end] : s).ToLowerInvariant();
        if (host.Length == 0) return false;
        if (host.All(char.IsDigit) && host.Length >= 8) return true;
        if (host.StartsWith("0x") || host.Split('.').Any(p => p.StartsWith("0x"))) return host.Split('.').All(p => p.Length > 0);
        var parts = host.Split('.');
        return parts.Length is >= 2 and <= 4 && parts.All(p => p.Length > 0 && p.All(char.IsDigit)) && parts.Any(p => p.Length > 1 && p[0] == '0');
    }
}
