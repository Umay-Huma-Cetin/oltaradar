using System.Net;

namespace OltaRadar.Core;

/// <summary>
/// Bir bağlantıyı açmadan, yalnızca metin olarak parçalarına ayırır.
/// Sistem hiçbir bağlantıya istek göndermez; analiz tamamen çevrim dışıdır.
/// </summary>
public sealed class ParsedUrl
{
    public string Original { get; }
    public string Normalized { get; }
    public string Scheme { get; }
    public string Host { get; }
    public int Port { get; }
    public bool HasExplicitPort { get; }
    public string Path { get; }
    public string Query { get; }
    public string RegisteredDomain { get; }
    public string Subdomain { get; }
    public string Tld { get; }
    public bool IsIpAddress { get; }
    public bool IsValid { get; }

    private ParsedUrl(string original, string normalized, string scheme, string host, int port, bool explicitPort,
        string path, string query, string registeredDomain, string subdomain, string tld, bool isIp, bool valid)
    {
        Original = original; Normalized = normalized; Scheme = scheme; Host = host; Port = port;
        HasExplicitPort = explicitPort; Path = path; Query = query; RegisteredDomain = registeredDomain;
        Subdomain = subdomain; Tld = tld; IsIpAddress = isIp; IsValid = valid;
    }

    private static readonly HashSet<string> SecondLevelGeneric = new(StringComparer.OrdinalIgnoreCase)
    {
        "com", "co", "net", "org", "gov", "edu", "ac", "gen", "biz", "info", "web", "bel", "k12", "av", "or", "ne", "go"
    };

    public static ParsedUrl Parse(string? input)
    {
        var original = (input ?? string.Empty).Trim();
        var normalized = original;

        // Kullanıcılar çoğu zaman şemasız yapıştırır: "ornek.com/giris"
        if (!normalized.Contains("://", StringComparison.Ordinal))
            normalized = "http://" + normalized;

        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
            return new ParsedUrl(original, normalized, "", "", 0, false, "", "", "", "", "", false, false);

        var host = uri.Host.TrimEnd('.').ToLowerInvariant();
        // IdnHost yerine ham host kullanılır; punycode (xn--) bilgisini kaybetmemek için.
        var isIp = IPAddress.TryParse(host.Trim('[', ']'), out _);

        string registered = host, sub = "", tld = "";
        if (!isIp)
        {
            var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
            tld = labels.Length > 0 ? labels[^1] : "";
            var take = 2;
            // İki parçalı ülke uzantıları: com.tr, co.uk, com.pk, org.cy ... (ikinci düzey genel ad + iki harfli ülke kodu)
            if (labels.Length >= 3 && (BrandCatalog.MultiPartSuffixes.Contains(labels[^2] + "." + labels[^1])
                || (labels[^1].Length == 2 && SecondLevelGeneric.Contains(labels[^2]))))
                take = 3;
            if (labels.Length > take)
            {
                registered = string.Join('.', labels[^take..]);
                sub = string.Join('.', labels[..^take]);
            }
        }

        var authority = uri.GetComponents(UriComponents.Port, UriFormat.UriEscaped);
        var explicitPort = !string.IsNullOrEmpty(authority);

        return new ParsedUrl(
            original, normalized, uri.Scheme.ToLowerInvariant(), host, uri.Port, explicitPort,
            uri.AbsolutePath, uri.Query.TrimStart('?'), registered, sub, tld, isIp, true);
    }
}
