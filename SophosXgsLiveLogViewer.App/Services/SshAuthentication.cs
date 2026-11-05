using System.IO;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;
using Renci.SshNet.Security;
using SophosXgsLiveLogViewer.App.Models;

namespace SophosXgsLiveLogViewer.App.Services;

internal sealed class SshProfileException(string message) : Exception(message);

internal sealed class SshAuthentication : IDisposable
{
    internal const int MaxPrivateKeyBytes = 128 * 1024;
    private readonly PrivateKeyFile? _key;
    private readonly AuthenticationMethod _method;

    private SshAuthentication(FirewallProfile profile, PrivateKeyFile? key, AuthenticationMethod method)
    {
        _key = key;
        _method = method;
        ConnectionInfo = new ConnectionInfo(profile.Host, profile.Port, profile.Username, method)
        {
            Timeout = TimeSpan.FromSeconds(10),
            RetryAttempts = 1
        };
        SshAlgorithmPolicy.Apply(ConnectionInfo, profile.SshSecurityMode);
    }

    public ConnectionInfo ConnectionInfo { get; }

    public static SshAuthentication Create(FirewallProfile profile)
    {
        if (string.IsNullOrWhiteSpace(profile.Host)) throw new SshProfileException("Host/IP is required.");
        if (profile.Port is < 1 or > 65535) throw new SshProfileException("SSH port must be between 1 and 65535.");
        if (string.IsNullOrWhiteSpace(profile.Username)) throw new SshProfileException("Username is required.");
        if (!Enum.IsDefined(profile.SshSecurityMode)) throw new SshProfileException("Invalid SSH security mode.");

        PrivateKeyFile? key = null;
        AuthenticationMethod? method = null;
        try
        {
            switch (profile.AuthenticationMode)
            {
                case SshAuthenticationMode.Password:
                    if (string.IsNullOrEmpty(profile.Password)) throw new SshProfileException("Password is required.");
                    method = new PasswordAuthenticationMethod(profile.Username, profile.Password);
                    break;
                case SshAuthenticationMode.PrivateKey:
                    key = LoadPrivateKey(profile.PrivateKeyData, profile.PrivateKeyPassphrase);
                    if (profile.SshSecurityMode == SshSecurityMode.Strict && key.Key is RsaKey { KeyLength: < 2048 })
                        throw new SshProfileException("Strict SSH mode requires RSA keys of at least 2048 bits.");
                    var algorithms = key.HostKeyAlgorithms.Where(algorithm =>
                        profile.SshSecurityMode == SshSecurityMode.Compatibility ||
                        algorithm.Name is "ssh-ed25519" or "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384"
                            or "ecdsa-sha2-nistp521" or "rsa-sha2-256" or "rsa-sha2-512").ToArray();
                    if (algorithms.Length == 0) throw new SshProfileException("The private key has no permitted SSH signature algorithm.");
                    method = new PrivateKeyAuthenticationMethod(profile.Username, new KeySource(algorithms));
                    break;
                default:
                    throw new SshProfileException("Invalid authentication mode.");
            }
            return new SshAuthentication(profile, key, method);
        }
        catch
        {
            method?.Dispose();
            key?.Dispose();
            throw;
        }
    }

    internal static string ImportPrivateKey(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > MaxPrivateKeyBytes)
            throw new SshProfileException("Choose a private key file no larger than 128 KiB.");
        var bytes = new byte[checked((int)file.Length)];
        try
        {
            file.ReadExactly(bytes);
            return new UTF8Encoding(false, true).GetString(bytes).TrimStart('\uFEFF');
        }
        catch (DecoderFallbackException)
        {
            throw new SshProfileException("The private key file must be text in OpenSSH, PEM or PuTTY format.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static PrivateKeyFile LoadPrivateKey(string data, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(data)) throw new SshProfileException("Import a private key first.");
        if (data.Length > MaxPrivateKeyBytes || Encoding.UTF8.GetByteCount(data) > MaxPrivateKeyBytes)
            throw new SshProfileException("The private key exceeds 128 KiB.");
        var bytes = Encoding.UTF8.GetBytes(data);
        try
        {
            var ed25519 = LoadPkcs8Ed25519(data, passphrase);
            if (ed25519 is not null) return ed25519;
            using var stream = new MemoryStream(bytes, writable: false);
            try
            {
                return new PrivateKeyFile(stream, string.IsNullOrEmpty(passphrase) ? null : passphrase);
            }
            catch (AsnContentException) when (data.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
            {
                // SSH.NET 2026.0.0 rejects an optional EC parameter tag in some encrypted PKCS#8 files.
                // Use the platform parser and keep the normalized private key entirely in memory.
                using var ec = ECDsa.Create();
                ec.ImportFromEncryptedPem(data, passphrase);
                var der = ec.ExportECPrivateKey();
                try { return new PrivateKeyFile(new EcdsaKey(der)); }
                finally { CryptographicOperations.ZeroMemory(der); }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Library errors may include parts of the imported file. Never expose them in diagnostics.
            throw new SshProfileException("Cannot unlock the private key. Check its format and passphrase; a public .pub file is not a private key.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static PrivateKeyFile? LoadPkcs8Ed25519(string data, string passphrase)
    {
        if (!PemEncoding.TryFind(data, out var pem)) return null;
        var label = data[pem.Label];
        if (label is not ("PRIVATE KEY" or "ENCRYPTED PRIVATE KEY")) return null;
        var der = Convert.FromBase64String(data[pem.Base64Data]);
        var password = passphrase.ToCharArray();
        try
        {
            var parameters = label == "ENCRYPTED PRIVATE KEY"
                ? Org.BouncyCastle.Security.PrivateKeyFactory.DecryptKey(password, der)
                : Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(der);
            if (parameters is not Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters ed25519) return null;
            // SSH.NET 2026.0.0 treats the PKCS#8 OCTET STRING wrapper as seed bytes.
            var seed = ed25519.GetEncoded();
            try { return new PrivateKeyFile(new ED25519Key(seed)); }
            finally { CryptographicOperations.ZeroMemory(seed); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
            Array.Clear(password);
        }
    }

    public void Dispose()
    {
        _method.Dispose();
        if (_key?.Key is ED25519Key ed25519) CryptographicOperations.ZeroMemory(ed25519.PrivateKey);
        _key?.Dispose();
    }

    private sealed record KeySource(IReadOnlyCollection<HostAlgorithm> HostKeyAlgorithms) : IPrivateKeySource;
}
