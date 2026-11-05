using System.Security.Cryptography;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class ProfileVaultTests
{
    [Fact]
    public void KeyCredentialsAndPins_RoundTripOnlyInsideEncryptedVault()
    {
        var path = Path.Combine(Path.GetTempPath(), $"sxlv-vault-test-{Guid.NewGuid():N}.json");
        var master = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var profile = SshAuthenticationTests.KeyProfile(ec: true, encrypted: true);
        var fingerprint = SshHostKeyTrustTests.Fingerprint();
        try
        {
            using (var vault = ProfileVault.CreateNew(master, path))
            {
                vault.Profiles.Add(profile);
                SshHostKeyTrust.Verify(profile, fingerprint, vault.Save);
            }
            var json = File.ReadAllText(path);
            Assert.DoesNotContain(profile.PrivateKeyPassphrase, json);
            Assert.DoesNotContain("PRIVATE KEY", json);
            Assert.DoesNotContain(profile.Username, json);
            Assert.DoesNotContain(fingerprint, json);
            Assert.Throws<UnauthorizedAccessException>(() => ProfileVault.Unlock("wrong master password", path));
            using var unlocked = ProfileVault.Unlock(master, path);
            var restored = Assert.Single(unlocked.Profiles);
            Assert.Equal(profile.AuthenticationMode, restored.AuthenticationMode);
            Assert.Equal(profile.PrivateKeyData, restored.PrivateKeyData);
            Assert.Equal(profile.PrivateKeyPassphrase, restored.PrivateKeyPassphrase);
            Assert.Equal(fingerprint, restored.ExpectedHostKeySha256);
            using var authentication = SshAuthentication.Create(restored);
        }
        finally { File.Delete(path); File.Delete(path + ".tmp"); }
    }
}
