using System.Security.Cryptography;

namespace OltaRadar.Security;

public enum LoginOutcome { Success, WrongPassword, LockedOut }

/// <summary>
/// Yönetici girişini kaba kuvvet denemelerine karşı korur.
/// Arka arkaya 5 yanlış şifreden sonra giriş 5 dakika kilitlenir; her yeni kilitte süre ikiye katlanır.
/// Deneme sayısı diske yazılır; uygulamayı kapatıp açmak kilidi kaldırmaz.
/// </summary>
public sealed class AdminGuard
{
    public const int MaxAttempts = 5;
    private static readonly TimeSpan BaseLockout = TimeSpan.FromMinutes(5);

    private readonly SecurityPaths _paths;
    private readonly AuditKeyStore _keys;

    public AdminGuard(SecurityPaths paths, AuditKeyStore keys)
    {
        _paths = paths;
        _keys = keys;
    }

    public DateTime? LockedUntilUtc
    {
        get
        {
            var s = Load();
            return s.LockedUntil > DateTime.UtcNow ? s.LockedUntil : null;
        }
    }

    public (LoginOutcome Outcome, RSA? PrivateKey, int RemainingAttempts) TryLogin(string password)
    {
        var s = Load();
        if (s.LockedUntil > DateTime.UtcNow)
            return (LoginOutcome.LockedOut, null, 0);

        var key = _keys.TryUnlockPrivateKey(password);
        if (key is not null)
        {
            Save(new GuardState(0, DateTime.MinValue, 0));
            return (LoginOutcome.Success, key, MaxAttempts);
        }

        var failures = s.Failures + 1;
        if (failures >= MaxAttempts)
        {
            var lockouts = s.Lockouts + 1;
            var until = DateTime.UtcNow + TimeSpan.FromTicks(BaseLockout.Ticks * (1L << Math.Min(lockouts - 1, 6)));
            Save(new GuardState(0, until, lockouts));
            return (LoginOutcome.LockedOut, null, 0);
        }

        Save(s with { Failures = failures });
        return (LoginOutcome.WrongPassword, null, MaxAttempts - failures);
    }

    private sealed record GuardState(int Failures, DateTime LockedUntil, int Lockouts);

    private GuardState Load()
    {
        try
        {
            var p = File.ReadAllText(_paths.GuardStateFile).Split('|');
            return new GuardState(int.Parse(p[0]), new DateTime(long.Parse(p[1]), DateTimeKind.Utc), int.Parse(p[2]));
        }
        catch
        {
            return new GuardState(0, DateTime.MinValue, 0);
        }
    }

    private void Save(GuardState s)
    {
        try
        {
            _paths.EnsureCreated();
            File.WriteAllText(_paths.GuardStateFile, $"{s.Failures}|{s.LockedUntil.Ticks}|{s.Lockouts}");
        }
        catch { }
    }
}
