namespace OltaRadar.Core;

/// <summary>
/// Oltalama saldırılarında en sık taklit edilen kurumların resmi alan adları.
/// Bir bağlantıda kurum adı geçiyor ama kayıtlı alan adı resmi olanlardan biri değilse
/// bu durum "kurum taklidi" olarak değerlendirilir.
/// </summary>
public static class BrandCatalog
{
    public sealed record Brand(string Name, KurumTuru Tur, string[] Tokens, string[] OfficialDomains);

    public static readonly IReadOnlyList<Brand> Brands = new List<Brand>
    {
        new("e-Devlet",            KurumTuru.Kamu,     new[] { "edevlet", "e-devlet", "turkiyegov", "turkiye-gov" }, new[] { "turkiye.gov.tr" }),
        new("Gelir İdaresi",       KurumTuru.Kamu,     new[] { "gib", "gelirdaresi", "gelir-idaresi", "ivd" },       new[] { "gib.gov.tr" }),
        new("SGK",                 KurumTuru.Kamu,     new[] { "sgk" },                                            new[] { "sgk.gov.tr" }),
        new("PTT",                 KurumTuru.Kamu,     new[] { "ptt", "pttkargo", "pttavm" },                        new[] { "ptt.gov.tr", "pttavm.com" }),
        new("HGS / KGM",           KurumTuru.Kamu,     new[] { "hgs", "kgm" },                                     new[] { "kgm.gov.tr", "hgs.com.tr" }),
        new("e-Nabız",             KurumTuru.Kamu,     new[] { "enabiz", "e-nabiz" },                               new[] { "enabiz.gov.tr" }),
        new("MHRS",                KurumTuru.Kamu,     new[] { "mhrs" },                                           new[] { "mhrs.gov.tr" }),
        new("Hazine ve Maliye",    KurumTuru.Kamu,     new[] { "hazinemaliye", "hazine-maliye", "hmb" },            new[] { "hmb.gov.tr" }),
        new("Emniyet (EGM)",       KurumTuru.Kamu,     new[] { "egm", "emniyetgenel" },                             new[] { "egm.gov.tr" }),
        new("TÜVTÜRK",             KurumTuru.Kamu,     new[] { "tuvturk" },                                        new[] { "tuvturk.com.tr" }),
        new("İzmirim Kart / ESHOT", KurumTuru.Kamu,    new[] { "izmirimkart", "izmirkart", "eshot" },               new[] { "izmirimkart.com.tr", "eshot.gov.tr" }),
        new("İstanbulkart",        KurumTuru.Kamu,     new[] { "istanbulkart" },                                   new[] { "istanbulkart.istanbul" }),
        new("Ziraat Bankası",      KurumTuru.Finans,   new[] { "ziraat", "ziraatbank" },                            new[] { "ziraatbank.com.tr", "ziraatkatilim.com.tr", "ziraatyatirim.com.tr" }),
        new("Garanti BBVA",        KurumTuru.Finans,   new[] { "garanti", "garantibbva" },                          new[] { "garantibbva.com.tr", "garanti.com.tr" }),
        new("Denizbank",           KurumTuru.Finans,   new[] { "denizbank" },                                      new[] { "denizbank.com" }),
        new("Kuveyt Türk",         KurumTuru.Finans,   new[] { "kuveytturk" },                                     new[] { "kuveytturk.com.tr" }),
        new("TEB",                 KurumTuru.Finans,   new[] { "teb" },                                            new[] { "teb.com.tr" }),
        new("Şekerbank",           KurumTuru.Finans,   new[] { "sekerbank" },                                      new[] { "sekerbank.com.tr" }),
        new("Papara",              KurumTuru.Finans,   new[] { "papara" },                                         new[] { "papara.com" }),
        new("Enerjisa",            KurumTuru.Ticari,   new[] { "enerjisa" },                                       new[] { "enerjisa.com.tr" }),
        new("CK Enerji",           KurumTuru.Ticari,   new[] { "ckenerji" },                                       new[] { "ckenerji.com.tr" }),
        new("Türk Hava Yolları",   KurumTuru.Ticari,   new[] { "turkishairlines", "thy" },                          new[] { "turkishairlines.com", "thy.com" }),
        new("Pegasus",             KurumTuru.Ticari,   new[] { "flypgs", "pegasus" },                               new[] { "flypgs.com" }),
        new("Letgo",               KurumTuru.Ticari,   new[] { "letgo" },                                          new[] { "letgo.com" }),
        new("n11",                 KurumTuru.Ticari,   new[] { "n11" },                                            new[] { "n11.com" }),
        new("Yemeksepeti",         KurumTuru.Ticari,   new[] { "yemeksepeti" },                                    new[] { "yemeksepeti.com" }),
        new("A101",                KurumTuru.Ticari,   new[] { "a101" },                                           new[] { "a101.com.tr" }),
        new("Migros",              KurumTuru.Ticari,   new[] { "migros" },                                         new[] { "migros.com.tr" }),
        new("MNG Kargo",           KurumTuru.Ticari,   new[] { "mngkargo" },                                       new[] { "mngkargo.com.tr" }),
        new("Sürat Kargo",         KurumTuru.Ticari,   new[] { "suratkargo" },                                     new[] { "suratkargo.com.tr" }),
        new("İş Bankası",          KurumTuru.Finans,   new[] { "isbank", "isbankasi", "is-bankasi" },               new[] { "isbank.com.tr" }),
        new("Akbank",              KurumTuru.Finans,   new[] { "akbank" },                                         new[] { "akbank.com" }),
        new("Yapı Kredi",          KurumTuru.Finans,   new[] { "yapikredi", "yapi-kredi" },                         new[] { "yapikredi.com.tr" }),
        new("Halkbank",            KurumTuru.Finans,   new[] { "halkbank" },                                       new[] { "halkbank.com.tr" }),
        new("VakıfBank",           KurumTuru.Finans,   new[] { "vakifbank" },                                      new[] { "vakifbank.com.tr" }),
        new("QNB",                 KurumTuru.Finans,   new[] { "qnb", "finansbank", "enpara" },                     new[] { "qnb.com.tr", "enpara.com" }),
        new("PayPal",              KurumTuru.Finans,   new[] { "paypal" },                                         new[] { "paypal.com" }),
        new("Trendyol",            KurumTuru.Ticari,   new[] { "trendyol" },                                       new[] { "trendyol.com" }),
        new("Hepsiburada",         KurumTuru.Ticari,   new[] { "hepsiburada" },                                    new[] { "hepsiburada.com" }),
        new("Sahibinden",          KurumTuru.Ticari,   new[] { "sahibinden" },                                     new[] { "sahibinden.com" }),
        new("Yurtiçi Kargo",       KurumTuru.Ticari,   new[] { "yurtici", "yurticikargo" },                         new[] { "yurticikargo.com" }),
        new("Aras Kargo",          KurumTuru.Ticari,   new[] { "araskargo" },                                      new[] { "araskargo.com.tr" }),
        new("Turkcell",            KurumTuru.Ticari,   new[] { "turkcell" },                                       new[] { "turkcell.com.tr" }),
        new("Türk Telekom",        KurumTuru.Ticari,   new[] { "turktelekom" },                                    new[] { "turktelekom.com.tr" }),
        new("Vodafone",            KurumTuru.Ticari,   new[] { "vodafone" },                                       new[] { "vodafone.com.tr", "vodafone.com" }),
        new("Microsoft",           KurumTuru.Ticari,   new[] { "microsoft", "office365", "outlook", "onedrive" },   new[] { "microsoft.com", "office.com", "outlook.com", "live.com", "onedrive.com" }),
        new("Google",              KurumTuru.Ticari,   new[] { "google", "gmail" },                                new[] { "google.com", "google.com.tr", "gmail.com", "googleapis.com", "googleusercontent.com" }),
        new("Apple",               KurumTuru.Ticari,   new[] { "apple", "icloud", "appleid" },                      new[] { "apple.com", "icloud.com" }),
        new("Netflix",             KurumTuru.Ticari,   new[] { "netflix" },                                        new[] { "netflix.com" }),
        new("Instagram",           KurumTuru.Ticari,   new[] { "instagram" },                                      new[] { "instagram.com" }),
        new("WhatsApp",            KurumTuru.Ticari,   new[] { "whatsapp" },                                       new[] { "whatsapp.com" }),
    };

    /// <summary>Oltalama mesajlarında sık geçen yönlendirici kelimeler (Türkçe ve İngilizce).</summary>
    public static readonly string[] SuspiciousKeywords =
    {
        "login", "signin", "sign-in", "verify", "verification", "update", "secure", "account", "banking",
        "confirm", "password", "wallet", "unlock", "suspend", "billing", "invoice", "refund",
        "giris", "dogrula", "dogrulama", "guncelle", "sifre", "hesap", "onay", "iade", "odeme",
        "kargo", "teslimat", "ceza", "borc", "tebligat", "kampanya", "hediye", "cekilis", "musteri",
        "firsat", "indirim", "basvuru", "sorgula", "fatura", "bakiye", "aidat", "destek", "yardim", "odul", "puan"
    };

    /// <summary>Kısaltma servisleri hedefi gizlediği için ayrıca işaretlenir.</summary>
    public static readonly HashSet<string> Shorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
        "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd"
    };

    /// <summary>Ucuz ve kötüye kullanım oranı yüksek olarak raporlanan üst düzey alan adları.</summary>
    public static readonly HashSet<string> RiskyTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "support", "rest", "fit",
        "cam", "icu", "buzz", "monster", "sbs", "cfd", "live", "online", "site", "shop", "info", "zip", "mov"
    };

    /// <summary>
    /// Herkesin içerik yükleyebildiği ortak platformlar. Oltalama sayfaları sık sık burada barındırılır,
    /// ama bu alan adlarını engellemek kurumun tüm Google, GitHub vb. erişimini keser.
    /// Bu yüzden bunlar için yalnızca tam adres göstergesi üretilir, alan adı engellenmez.
    /// </summary>
    public static readonly HashSet<string> SharedPlatforms = new(StringComparer.OrdinalIgnoreCase)
    {
        "google.com", "googleusercontent.com", "googleapis.com", "firebaseapp.com", "web.app", "appspot.com",
        "github.com", "github.io", "githubusercontent.com", "gitlab.io", "microsoft.com", "live.com", "office.com",
        "sharepoint.com", "onedrive.com", "1drv.ms", "azurewebsites.net", "windows.net", "amazonaws.com", "cloudfront.net",
        "dropbox.com", "wetransfer.com", "box.com", "notion.site", "wixsite.com", "weebly.com", "blogspot.com",
        "wordpress.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "glitch.me", "herokuapp.com",
        "000webhostapp.com", "forms.gle", "typeform.com", "jotform.com", "linktr.ee", "t.me", "telegra.ph",
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly"
    };

    /// <summary>Alan adı engellenebilir mi? Ortak platformlar ve kurumların resmi adresleri engellenmez.</summary>
    public static bool IsBlockable(string registeredDomain) =>
        registeredDomain.Length > 0
        && !SharedPlatforms.Contains(registeredDomain)
        && !Brands.Any(b => b.OfficialDomains.Any(d => d.Equals(registeredDomain, StringComparison.OrdinalIgnoreCase)
                                                    || d.EndsWith("." + registeredDomain, StringComparison.OrdinalIgnoreCase)));

    /// <summary>eTLD+1 hesabı için iki parçalı soneklerin kısa listesi.</summary>
    public static readonly HashSet<string> MultiPartSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.tr", "gov.tr", "edu.tr", "org.tr", "net.tr", "gen.tr", "bel.tr", "k12.tr", "av.tr", "biz.tr", "info.tr",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "com.br", "co.jp", "co.in", "com.cn", "com.mx", "co.za"
    };
}

public enum KurumTuru
{
    Yok = 0,
    Ticari = 1,
    Finans = 2,
    Kamu = 3
}
