using System.Text;
using System.Text.Json;

namespace OltaRadar.Core;

/// <summary>
/// Tespit edilen oltalama göstergelerini STIX 2.1 biçiminde dışa aktarır.
/// STIX, kurumlar arasında tehdit bilgisi paylaşımı için kullanılan uluslararası standarttır (OASIS);
/// MISP, OpenCTI gibi platformlar ve güvenlik duvarları bu dosyayı doğrudan içe alabilir.
///
/// Paylaşım sınıflandırması TLP (Traffic Light Protocol) ile işaretlenir. Varsayılan TLP:AMBER'dır:
/// yalnızca kurum içinde ve bilmesi gerekenlerle paylaşılır.
///
/// Kişisel veri içeren bağlantılar (TC kimlik no, telefon, e-posta) tam adres olarak paylaşılmaz;
/// yalnızca alan adı göstergesi üretilir (KVKK veri minimizasyonu).
/// Google, GitHub gibi ortak platformlar için alan adı göstergesi üretilmez; bunları engellemek tüm hizmeti keser.
/// </summary>
public static class StixExporter
{
    public enum Tlp { Clear, Green, Amber, Red }

    // STIX 2.1 belirtiminde tanımlı sabit TLP işaret kimlikleri
    private static string TlpId(Tlp t) => t switch
    {
        Tlp.Clear => "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
        Tlp.Green => "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        Tlp.Red => "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
        _ => "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
    };

    public sealed record Finding(string Url, string RegisteredDomain, string? TargetBrand, double Score, DateTime FirstSeenUtc, DateTime LastSeenUtc);

    public static string Export(IEnumerable<Finding> findings, Func<string, bool> containsPersonalData, Tlp tlp = Tlp.Amber)
    {
        var now = Ts(DateTime.UtcNow);
        var identityId = "identity--" + Guid.NewGuid();
        var marking = TlpId(tlp);

        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("type", "bundle");
            w.WriteString("id", "bundle--" + Guid.NewGuid());
            w.WriteStartArray("objects");

            w.WriteStartObject();
            w.WriteString("type", "identity");
            w.WriteString("spec_version", "2.1");
            w.WriteString("id", identityId);
            w.WriteString("created", now);
            w.WriteString("modified", now);
            w.WriteString("name", "OltaRadar");
            w.WriteString("identity_class", "system");
            w.WriteEndObject();

            var domainsDone = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in findings)
            {
                var brand = f.TargetBrand is null ? "" : $" ({f.TargetBrand} taklidi)";
                var confidence = (int)Math.Round(Math.Clamp(f.Score, 0, 1) * 100);

                // Tam adres göstergesi yalnızca kişisel veri içermiyorsa
                if (!containsPersonalData(f.Url))
                    WriteIndicator(w, identityId, marking, now, f, $"Oltalama bağlantısı{brand}",
                        $"[url:value = '{Escape(f.Url)}']", confidence);

                // Alan adı göstergesi: her alan adı için bir kez; ortak platformlar ve resmi adresler hariç
                if (BrandCatalog.IsBlockable(f.RegisteredDomain) && domainsDone.Add(f.RegisteredDomain))
                    WriteIndicator(w, identityId, marking, now, f, $"Oltalama alan adı{brand}",
                        $"[domain-name:value = '{Escape(f.RegisteredDomain)}']", confidence);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteIndicator(Utf8JsonWriter w, string identityId, string marking, string now, Finding f,
        string name, string pattern, int confidence)
    {
        w.WriteStartObject();
        w.WriteString("type", "indicator");
        w.WriteString("spec_version", "2.1");
        w.WriteString("id", "indicator--" + Guid.NewGuid());
        w.WriteString("created_by_ref", identityId);
        w.WriteString("created", now);
        w.WriteString("modified", now);
        w.WriteString("name", name);
        w.WriteStartArray("indicator_types"); w.WriteStringValue("malicious-activity"); w.WriteEndArray();
        w.WriteString("pattern", pattern);
        w.WriteString("pattern_type", "stix");
        w.WriteString("valid_from", Ts(f.FirstSeenUtc));
        w.WriteNumber("confidence", confidence);
        w.WriteStartArray("labels"); w.WriteStringValue("phishing"); w.WriteEndArray();
        w.WriteStartArray("object_marking_refs"); w.WriteStringValue(marking); w.WriteEndArray();
        w.WriteEndObject();
    }

    /// <summary>STIX desen dilinde tek tırnak ve ters bölü kaçışlanır.</summary>
    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("'", "\\'");

    private static string Ts(DateTime utc) => utc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'");
}
