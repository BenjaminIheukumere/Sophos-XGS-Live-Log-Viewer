using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class FirewallProfileTests
{
    [Fact]
    public void Clone_PreservesCredentialsAndHostKeyWithoutSharingSelections()
    {
        var profile = new FirewallProfile
        {
            AuthenticationMode = SshAuthenticationMode.PrivateKey,
            PrivateKeyData = "test key placeholder",
            PrivateKeyPassphrase = "test phrase",
            ExpectedHostKeySha256 = "test fingerprint",
            SelectedLogKeys = ["firewall"]
        };

        var clone = profile.Clone();

        Assert.Equal(profile.AuthenticationMode, clone.AuthenticationMode);
        Assert.Equal(profile.PrivateKeyData, clone.PrivateKeyData);
        Assert.Equal(profile.PrivateKeyPassphrase, clone.PrivateKeyPassphrase);
        Assert.Equal(profile.ExpectedHostKeySha256, clone.ExpectedHostKeySha256);
        clone.SelectedLogKeys.Clear();
        Assert.Single(profile.SelectedLogKeys);
    }

    [Fact]
    public void LegacyProfile_DefaultsToPasswordAndIgnoresObsoleteSourceFlags()
    {
        var profile = System.Text.Json.JsonSerializer.Deserialize<FirewallProfile>(
            """{"Username":"admin","Password":"test-password","SourceMode":1,"UseSophosAdvancedShell":false}""")!;
        Assert.Equal(SshAuthenticationMode.Password, profile.AuthenticationMode);
        Assert.Equal("test-password", profile.Password);
        Assert.Empty(profile.PrivateKeyData);
        var saved = System.Text.Json.JsonSerializer.Serialize(profile);
        Assert.DoesNotContain("SourceMode", saved);
        Assert.DoesNotContain("UseSophosAdvancedShell", saved);
    }
}
