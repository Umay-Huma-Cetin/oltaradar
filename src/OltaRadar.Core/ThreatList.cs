namespace OltaRadar.Core;

/// <summary>Bilinen zararlı adreslerin listesi (ör. USOM). Modelden bağımsız, kesin bir kaynaktır.</summary>
public interface IThreatList
{
    string SourceName { get; }
    string SnapshotInfo { get; }
    int Count { get; }

    /// <summary>Adres veya üst alan adlarından biri listede mi? Eşleşen kaydı döndürür.</summary>
    bool TryMatch(ParsedUrl url, out string matched);
}

/// <summary>
/// USOM (Ulusal Siber Olaylara Müdahale Merkezi) zararlı bağlantı listesi.
/// Liste çevrim dışı tutulur; uygulama internete çıkmaz. Kaynak: siberguvenlik.gov.tr (kamuya açık liste).
/// Eşleştirme alan adı düzeyinde yapılır: "kotu.site" listedeyse "giris.kotu.site" de eşleşir.
/// Ortak platformlarda (Google, GitHub vb.) yalnızca tam alt alan adı eşleşmesi geçerlidir; üst alan adına çıkılmaz.
/// </summary>
public sealed class UsomList : IThreatList
{
    private readonly HashSet<string> _hosts;

    public string SourceName => "USOM";
    public string SnapshotInfo { get; }
    public int Count => _hosts.Count;

    private UsomList(HashSet<string> hosts, string info)
    {
        _hosts = hosts;
        SnapshotInfo = info;
    }

    public static UsomList Load(string path)
    {
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var info = "";
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('#'))
            {
                if (info.Length == 0) info = line.TrimStart('#', ' ');
                continue;
            }
            var host = Normalize(line);
            if (host.Length > 0) hosts.Add(host);
        }
        return new UsomList(hosts, info);
    }

    public bool TryMatch(ParsedUrl url, out string matched)
    {
        matched = "";
        if (!url.IsValid) return false;
        var host = Normalize(url.Host);
        if (_hosts.Contains(host)) { matched = host; return true; }
        if (url.IsIpAddress) return false;

        // Ortak platformlarda üst alan adına çıkmak (ör. github.io) tüm platformu zararlı saymak olur.
        if (BrandCatalog.SharedPlatforms.Contains(url.RegisteredDomain)) return false;

        var labels = host.Split('.');
        var minLabels = url.RegisteredDomain.Count(c => c == '.') + 1;
        for (var i = 1; labels.Length - i >= minLabels; i++)
        {
            var parent = string.Join('.', labels[i..]);
            if (_hosts.Contains(parent)) { matched = parent; return true; }
        }
        return false;
    }

    private static string Normalize(string entry)
    {
        var s = entry.Trim().ToLowerInvariant();
        var scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) s = s[(scheme + 3)..];
        var end = s.IndexOfAny(new[] { '/', '?', '#', ':' });
        if (end >= 0) s = s[..end];
        s = s.TrimEnd('.');
        return s.StartsWith("www.", StringComparison.Ordinal) ? s[4..] : s;
    }
}
