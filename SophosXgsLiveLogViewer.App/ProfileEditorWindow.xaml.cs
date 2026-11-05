using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.App;

public partial class ProfileEditorWindow : Window
{
    private readonly FirewallProfile _profile;
    private string _privateKeyData;
    private bool _closed;

    public ProfileEditorWindow(FirewallProfile profile)
    {
        InitializeComponent();
        WindowTheme.ApplyDarkFrame(this);
        _profile = profile.Clone();
        _privateKeyData = _profile.PrivateKeyData;
        NameBox.Text = _profile.Name;
        HostBox.Text = _profile.Host;
        PortBox.Text = _profile.Port.ToString();
        UsernameBox.Text = _profile.Username;
        PasswordBox.Password = _profile.Password;
        KeyPassphraseBox.Password = _profile.PrivateKeyPassphrase;
        SshSecurityModeBox.ItemsSource = Enum.GetValues<SshSecurityMode>();
        SshSecurityModeBox.SelectedItem = _profile.SshSecurityMode;
        AuthenticationModeBox.ItemsSource = new[] { "Password", "SSH private key" };
        AuthenticationModeBox.SelectedIndex = _profile.AuthenticationMode == SshAuthenticationMode.PrivateKey ? 1 : 0;
        ExtraFilesBox.Text = _profile.ExtraLogFiles;
        UpdateKeyStatus();
        Loaded += (_, _) => NameBox.Focus();
        Closed += (_, _) => _closed = true;
    }

    public FirewallProfile? Profile { get; private set; }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!SaveButton.IsEnabled) return;
        ErrorText.Text = string.Empty;
        SaveButton.IsEnabled = FormPanel.IsEnabled = false;
        try
        {
            var profile = ReadProfile();
            await Task.Run(() => { using var authentication = SshAuthentication.Create(profile); });
            if (_closed) return;
            Profile = profile;
            DialogResult = true;
        }
        catch (SshProfileException ex)
        {
            if (!_closed) ErrorText.Text = ex.Message;
        }
        finally
        {
            if (!_closed) SaveButton.IsEnabled = FormPanel.IsEnabled = true;
        }
    }

    internal FirewallProfile ReadProfile()
    {
        if (string.IsNullOrWhiteSpace(NameBox.Text)) throw new SshProfileException("Profile name is required.");
        if (!int.TryParse(PortBox.Text, out var port) || port is < 1 or > 65535)
            throw new SshProfileException("SSH port must be between 1 and 65535.");
        var profile = _profile.Clone();
        profile.Name = NameBox.Text.Trim();
        profile.Host = HostBox.Text.Trim();
        profile.Port = port;
        profile.Username = UsernameBox.Text.Trim();
        profile.AuthenticationMode = AuthenticationModeBox.SelectedIndex == 1
            ? SshAuthenticationMode.PrivateKey : SshAuthenticationMode.Password;
        profile.Password = profile.AuthenticationMode == SshAuthenticationMode.Password ? PasswordBox.Password : string.Empty;
        profile.PrivateKeyData = profile.AuthenticationMode == SshAuthenticationMode.PrivateKey ? _privateKeyData : string.Empty;
        profile.PrivateKeyPassphrase = profile.AuthenticationMode == SshAuthenticationMode.PrivateKey ? KeyPassphraseBox.Password : string.Empty;
        profile.SshSecurityMode = SshSecurityModeBox.SelectedItem is SshSecurityMode mode ? mode : SshSecurityMode.Strict;
        profile.ExtraLogFiles = ExtraFilesBox.Text.Trim();
        return profile;
    }

    private void AuthenticationMode_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var isKey = AuthenticationModeBox.SelectedIndex == 1;
        PasswordBox.Visibility = PasswordLabel.Visibility = isKey ? Visibility.Collapsed : Visibility.Visible;
        KeyPanel.Visibility = isKey ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ImportKey_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Import SSH private key", Filter = "Private key files|*", CheckFileExists = true };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            _privateKeyData = SshAuthentication.ImportPrivateKey(dialog.FileName);
            KeyPassphraseBox.Clear();
            ErrorText.Text = string.Empty;
            UpdateKeyStatus();
        }
        catch (SshProfileException ex) { ErrorText.Text = ex.Message; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ErrorText.Text = "The selected key file could not be read.";
        }
    }

    private void RemoveKey_Click(object sender, RoutedEventArgs e)
    {
        _privateKeyData = string.Empty;
        KeyPassphraseBox.Clear();
        UpdateKeyStatus();
    }

    private void UpdateKeyStatus() => KeyStatusText.Text = string.IsNullOrEmpty(_privateKeyData)
        ? "No private key imported" : "Private key loaded";

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
