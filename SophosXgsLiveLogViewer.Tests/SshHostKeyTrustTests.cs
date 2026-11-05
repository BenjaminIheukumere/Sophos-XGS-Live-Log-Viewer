using System.Security.Cryptography;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class SshHostKeyTrustTests
{
    internal static string Fingerprint() => "SHA256:" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=');

    [Fact]
    public void FirstConnection_PinsSilentlyAndMatchingReconnectDoesNotWriteAgain()
    {
        var profile = new FirewallProfile();
        var key = Fingerprint();
        var writes = 0;
        SshHostKeyTrust.Verify(profile, key, () => { writes++; Assert.Equal(key, profile.ExpectedHostKeySha256); });
        SshHostKeyTrust.Verify(profile, key, () => writes++);
        Assert.Equal(1, writes);
        Assert.Equal(key, profile.ExpectedHostKeySha256);
    }

    [Fact]
    public void ChangedKey_IsBlockedUntilExplicitlyAccepted()
    {
        var old = Fingerprint();
        var next = Fingerprint();
        var profile = new FirewallProfile { ExpectedHostKeySha256 = old };
        var writes = 0;
        var change = Assert.Throws<SshHostKeyChangedException>(() => SshHostKeyTrust.Verify(profile, next, () => writes++));
        Assert.Equal(old, profile.ExpectedHostKeySha256);
        Assert.Equal(0, writes);
        SshHostKeyTrust.AcceptChange(profile, change, () => writes++);
        Assert.Equal(next, profile.ExpectedHostKeySha256);
        Assert.Equal(1, writes);
        SshHostKeyTrust.Verify(profile, next, () => throw new InvalidOperationException());
        Assert.Throws<SshHostKeyChangedException>(() => SshHostKeyTrust.Verify(profile, old, () => { }));
    }

    [Fact]
    public void FingerprintComparison_IsCaseSensitive()
    {
        var key = "SHA256:" + new string('A', 43);
        var profile = new FirewallProfile { ExpectedHostKeySha256 = key };
        Assert.Throws<SshHostKeyChangedException>(() => SshHostKeyTrust.Verify(profile, "SHA256:a" + new string('A', 42), () => { }));
    }

    [Fact]
    public void SaveFailure_RestoresPreviousPinAndBlocksConnection()
    {
        var profile = new FirewallProfile();
        Assert.Throws<SshProfileException>(() => SshHostKeyTrust.Verify(profile, Fingerprint(), () => throw new IOException("test")));
        Assert.Null(profile.ExpectedHostKeySha256);
        profile.ExpectedHostKeySha256 = Fingerprint();
        var old = profile.ExpectedHostKeySha256;
        var change = new SshHostKeyChangedException(old, Fingerprint());
        Assert.Throws<SshProfileException>(() => SshHostKeyTrust.AcceptChange(profile, change, () => throw new UnauthorizedAccessException("test")));
        Assert.Equal(old, profile.ExpectedHostKeySha256);
    }

    [Fact]
    public void StaleConfirmation_CannotReplaceNewerPin()
    {
        var profile = new FirewallProfile { ExpectedHostKeySha256 = Fingerprint() };
        var change = new SshHostKeyChangedException(Fingerprint(), Fingerprint());
        Assert.Throws<SshProfileException>(() => SshHostKeyTrust.AcceptChange(profile, change, () => { }));
    }

    [Theory]
    [InlineData("")]
    [InlineData("MD5:aa:bb")]
    [InlineData("SHA256:invalid")]
    public void InvalidFingerprint_IsNotSaved(string fingerprint)
    {
        var profile = new FirewallProfile();
        Assert.Throws<SshProfileException>(() => SshHostKeyTrust.Verify(profile, fingerprint, () => throw new Exception("Must not persist")));
        Assert.Null(profile.ExpectedHostKeySha256);
    }
}
