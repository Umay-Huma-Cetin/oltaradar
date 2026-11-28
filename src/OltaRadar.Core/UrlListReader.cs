namespace OltaRadar.Core;

/// <summary>Toplu analiz için .txt (satır başına bir bağlantı) veya .csv dosyası okur.</summary>
public static class UrlListReader
{
    public static List<string> Read(string path)
    {
        var lines = File.ReadAllLines(path);
        if (!path.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
            return lines.Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();

        if (lines.Length == 0) return new();
        var header = CsvParser.SplitLine(lines[0]);
        var col = header.FindIndex(h => h.Trim().Equals("url", StringComparison.OrdinalIgnoreCase));
        var start = col >= 0 ? 1 : 0;
        if (col < 0) col = 0;

        return lines.Skip(start)
            .Select(CsvParser.SplitLine)
            .Where(c => c.Count > col && c[col].Trim().Length > 0)
            .Select(c => c[col].Trim())
            .ToList();
    }
}

public static class CsvParser
{
    /// <summary>Tırnak içindeki virgülleri doğru işleyen basit CSV satır ayırıcı.</summary>
    public static List<string> SplitLine(string line)
    {
        var result = new List<string>();
        var sb = new System.Text.StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else inQuotes = !inQuotes;
            }
            else if (c == ',' && !inQuotes) { result.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        result.Add(sb.ToString());
        return result;
    }

    public static string Escape(string s) =>
        s.Contains(',') || s.Contains('"') || s.Contains('\n') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
}
