using System.Security.Cryptography;
using Renci.SshNet;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class SshAuthenticationTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void KeyMode_LoadsRsaAndEcdsaWithAndWithoutPassphrase(bool ec, bool encrypted)
    {
        var profile = KeyProfile(ec, encrypted);
        using var authentication = SshAuthentication.Create(profile);
        var method = Assert.IsType<PrivateKeyAuthenticationMethod>(Assert.Single(authentication.ConnectionInfo.AuthenticationMethods));
        var algorithms = Assert.Single(method.KeyFiles).HostKeyAlgorithms;
        Assert.NotEmpty(algorithms);
        Assert.DoesNotContain(algorithms, algorithm => algorithm.Name is "ssh-rsa" or "ssh-dss");
        Assert.Equal("operator", authentication.ConnectionInfo.Username);
        Assert.Equal(TimeSpan.FromSeconds(10), authentication.ConnectionInfo.Timeout);
    }

    [Fact]
    public void PasswordMode_OnlyUsesPasswordAndIgnoresInactiveKey()
    {
        var profile = new FirewallProfile { Host = "127.0.0.1", Username = "operator", Password = "test password", PrivateKeyData = "invalid inactive key" };
        using var authentication = SshAuthentication.Create(profile);
        Assert.IsType<PasswordAuthenticationMethod>(Assert.Single(authentication.ConnectionInfo.AuthenticationMethods));
    }

    [Theory]
    [InlineData(false, "")]
    [InlineData(false, "incorrect private passphrase")]
    [InlineData(true, "")]
    [InlineData(true, "incorrect private passphrase")]
    public void WrongOrMissingKeyPassphrase_FailsLocallyWithoutSensitiveError(bool ec, string phrase)
    {
        var profile = KeyProfile(ec, encrypted: true);
        profile.PrivateKeyPassphrase = phrase;
        var error = Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        Assert.Null(error.InnerException);
        Assert.DoesNotContain(profile.PrivateKeyData, error.ToString());
        Assert.DoesNotContain("incorrect private", error.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test-public-key")]
    [InlineData("sensitive-invalid-key-content")]
    public void InvalidKey_IsRejectedWithoutPasswordFallback(string key)
    {
        var profile = new FirewallProfile
        {
            Host = "127.0.0.1", Username = "operator", Password = "unused-password",
            AuthenticationMode = SshAuthenticationMode.PrivateKey, PrivateKeyData = key
        };
        var error = Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        Assert.DoesNotContain("sensitive-invalid-key-content", error.ToString());
        Assert.DoesNotContain(profile.Password, error.ToString());
    }

    [Fact]
    public void InvalidSettings_AreRejected()
    {
        var profile = new FirewallProfile { Host = "127.0.0.1", Username = "operator", Password = "test" };
        profile.AuthenticationMode = (SshAuthenticationMode)99;
        Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        profile.AuthenticationMode = SshAuthenticationMode.Password;
        profile.SshSecurityMode = (SshSecurityMode)99;
        Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        profile.SshSecurityMode = SshSecurityMode.Strict;
        profile.Port = 0;
        Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        profile.Port = 22;
        profile.Password = "";
        Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
    }

    [Fact]
    public void StrictMode_RejectsShortRsaKeys()
    {
        using var rsa = RSA.Create(1024);
        var profile = new FirewallProfile
        {
            Host = "127.0.0.1", Username = "operator", AuthenticationMode = SshAuthenticationMode.PrivateKey,
            PrivateKeyData = rsa.ExportPkcs8PrivateKeyPem()
        };
        Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
    }

    [Fact]
    public void Import_BoundsFileSizeAndDoesNotAlterOriginal()
    {
        var path = Path.Combine(Path.GetTempPath(), $"sxlv-key-test-{Guid.NewGuid():N}.key");
        try
        {
            var profile = KeyProfile(false, true);
            File.WriteAllText(path, profile.PrivateKeyData);
            Assert.Equal(profile.PrivateKeyData, SshAuthentication.ImportPrivateKey(path));
            Assert.Equal(profile.PrivateKeyData, File.ReadAllText(path));
            File.WriteAllBytes(path, [0xff, 0xfe, 0xfd]);
            Assert.Throws<SshProfileException>(() => SshAuthentication.ImportPrivateKey(path));
            File.WriteAllBytes(path, new byte[SshAuthentication.MaxPrivateKeyBytes + 1]);
            Assert.Throws<SshProfileException>(() => SshAuthentication.ImportPrivateKey(path));
            profile.PrivateKeyData = new string('x', SshAuthentication.MaxPrivateKeyBytes + 1);
            Assert.Throws<SshProfileException>(() => SshAuthentication.Create(profile));
        }
        finally { File.Delete(path); }
    }

    internal static FirewallProfile KeyProfile(bool ec, bool encrypted)
    {
        using AsymmetricAlgorithm key = ec ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : RSA.Create(2048);
        var phrase = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        return new FirewallProfile
        {
            Name = "Generated test profile", Host = "127.0.0.1", Username = "operator",
            AuthenticationMode = SshAuthenticationMode.PrivateKey,
            PrivateKeyData = encrypted
                ? key.ExportEncryptedPkcs8PrivateKeyPem(phrase, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10000))
                : key.ExportPkcs8PrivateKeyPem(),
            PrivateKeyPassphrase = encrypted ? phrase : ""
        };
    }
}
