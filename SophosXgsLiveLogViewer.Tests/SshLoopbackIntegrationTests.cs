using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Renci.SshNet;
using Renci.SshNet.Common;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class SshLoopbackIntegrationTests
{
    [Fact]
    [Trait("Category", "SshIntegration")]
    public async Task RealSsh_KeysPasswordsPinningRotationAndShellBootstrap()
    {
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("SXLV_TEST_PYTHON") ?? "python")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        info.ArgumentList.Add("-u");
        info.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ssh_loopback_server.py"));
        using var server = Process.Start(info)!;
        var stderr = server.StandardError.ReadToEndAsync();
        try
        {
            var firstLine = await server.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
            Assert.True(!string.IsNullOrEmpty(firstLine), "Loopback fixture failed. Install the test-only dependency: python -m pip install paramiko==5.0.0");
            using var config = JsonDocument.Parse(firstLine!);
            var root = config.RootElement;
            var profile = new FirewallProfile
            {
                Host = "127.0.0.1", Port = root.GetProperty("port").GetInt32(),
                Username = "test-admin", Password = root.GetProperty("password").GetString()!
            };
            var saves = 0;
            void Verify(string fingerprint) => SshHostKeyTrust.Verify(profile, fingerprint, () => saves++);
            void Connect()
            {
                using var authentication = SshAuthentication.Create(profile);
                using var client = new SshClient(authentication.ConnectionInfo);
                client.HostKeyReceived += (_, args) =>
                {
                    args.CanTrust = false;
                    Verify("SHA256:" + Convert.ToBase64String(SHA256.HashData(args.HostKey)).TrimEnd('='));
                    args.CanTrust = true;
                };
                client.Connect();
                Assert.True(client.IsConnected);
                client.Disconnect();
            }
            using (var service = new SshLogStreamService())
            using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
            {
                await Assert.ThrowsAsync<SshProfileException>(() => service.RunAsync(
                    profile, [LogDefinition.Find("firewall")!], LogFilter.MatchAll, _ => { }, _ => { }, _ => { },
                    fingerprint => SshHostKeyTrust.Verify(profile, fingerprint, () => throw new IOException("Synthetic vault failure")), cts.Token));
                Assert.Null(profile.ExpectedHostKeySha256);
                Assert.Equal(0, await Command("stats", "auth_requests"));
            }
            Connect();
            Connect();
            Assert.Equal(1, saves);
            Assert.Equal(root.GetProperty("fingerprints")[0].GetString(), profile.ExpectedHostKeySha256);
            foreach (var keyCase in root.GetProperty("cases").EnumerateArray())
            {
                profile.AuthenticationMode = SshAuthenticationMode.PrivateKey;
                profile.PrivateKeyData = keyCase.GetProperty("key").GetString()!;
                profile.PrivateKeyPassphrase = keyCase.GetProperty("phrase").GetString()!;
                try { Connect(); }
                catch (Exception ex) { throw new InvalidOperationException("SSH key case failed: " + keyCase.GetProperty("name").GetString(), ex); }
            }
            Connect();
            Assert.Equal(1, saves);
            profile.AuthenticationMode = SshAuthenticationMode.Password;
            var password = profile.Password;
            profile.Password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
            Assert.Throws<SshAuthenticationException>(Connect);
            profile.Password = password;

            async Task<int> Command(string command, string property)
            {
                await server.StandardInput.WriteLineAsync(command);
                await server.StandardInput.FlushAsync();
                using var stats = JsonDocument.Parse((await server.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)))!);
                return stats.RootElement.GetProperty(property).GetInt32();
            }
            var before = await Command("rotate", "auth_requests");
            using (var service = new SshLogStreamService())
            using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
            {
                var change = await Assert.ThrowsAsync<SshHostKeyChangedException>(() => service.RunAsync(
                    profile, [LogDefinition.Find("firewall")!], LogFilter.MatchAll, _ => { }, _ => { }, _ => { }, Verify, cts.Token));
                Assert.Equal(before, await Command("stats", "auth_requests"));
                Assert.Equal(1, saves);
                SshHostKeyTrust.AcceptChange(profile, change, () => saves++);
            }
            Connect();
            Assert.Equal(2, saves);
            Assert.Equal(root.GetProperty("fingerprints")[1].GetString(), profile.ExpectedHostKeySha256);
            foreach (var banner in new[] { false, true })
            {
                if (banner) await Command("banner", "auth_requests");
                using var service = new SshLogStreamService();
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var received = 0;
                try
                {
                    await service.RunAsync(profile, [LogDefinition.Find("firewall")!], LogFilter.MatchAll,
                        entry => { if (entry.SourceLogFile == "conntrack") { Interlocked.Increment(ref received); cts.Cancel(); } },
                        _ => { }, _ => { }, Verify, cts.Token);
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
                Assert.True(await service.StopAsync(TimeSpan.FromSeconds(5)), "SSH transport did not stop cleanly.");
                Assert.Equal(1, received);
            }
            Assert.Equal(2, await Command("stats", "bootstrap"));
            Assert.Equal(1, await Command("stats", "banner_accepted"));
        }
        finally
        {
            if (!server.HasExited)
            {
                await server.StandardInput.WriteLineAsync("quit");
                await server.StandardInput.FlushAsync();
                try { await server.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); }
                catch (TimeoutException) { server.Kill(entireProcessTree: true); await server.WaitForExitAsync(); }
            }
            await stderr;
        }
    }
}
