using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.App.Services;

internal sealed class SshHostKeyChangedException(string previousFingerprint, string newFingerprint)
    : Exception("The SSH host key has changed. Connection blocked pending confirmation.")
{
    public string PreviousFingerprint { get; } = previousFingerprint;
    public string NewFingerprint { get; } = newFingerprint;
}

internal static class SshHostKeyTrust
{
    public static void Verify(FirewallProfile profile, string fingerprint, Action persist)
    {
        ValidateFingerprint(fingerprint);
        var previous = profile.ExpectedHostKeySha256;
        if (string.IsNullOrWhiteSpace(previous))
        {
            Save(profile, fingerprint, persist);
        }
        else if (!string.Equals(previous.Trim(), fingerprint, StringComparison.Ordinal))
        {
            throw new SshHostKeyChangedException(previous, fingerprint);
        }
    }

    public static void AcceptChange(FirewallProfile profile, SshHostKeyChangedException change, Action persist)
    {
        if (!string.Equals(profile.ExpectedHostKeySha256, change.PreviousFingerprint, StringComparison.Ordinal))
            throw new SshProfileException("The saved host key changed while confirmation was open. Connect again.");
        ValidateFingerprint(change.NewFingerprint);
        Save(profile, change.NewFingerprint, persist);
    }

    private static void Save(FirewallProfile profile, string fingerprint, Action persist)
    {
        var previous = profile.ExpectedHostKeySha256;
        profile.ExpectedHostKeySha256 = fingerprint;
        try { persist(); }
        catch (Exception)
        {
            profile.ExpectedHostKeySha256 = previous;
            throw new SshProfileException("The SSH host key could not be saved to the vault. Connection blocked.");
        }
    }

    private static void ValidateFingerprint(string fingerprint)
    {
        Span<byte> hash = stackalloc byte[32];
        if (!fingerprint.StartsWith("SHA256:", StringComparison.Ordinal) || fingerprint.Length != 50
            || !Convert.TryFromBase64String(fingerprint[7..] + "=", hash, out var count) || count != 32)
            throw new SshProfileException("Invalid SSH host key fingerprint. Connection blocked.");
    }
}
