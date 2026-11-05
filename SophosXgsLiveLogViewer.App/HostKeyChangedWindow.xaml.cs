using System.Windows;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;

namespace SophosXgsLiveLogViewer.App;

public partial class HostKeyChangedWindow : Window
{
    internal HostKeyChangedWindow(FirewallProfile profile, SshHostKeyChangedException change)
    {
        InitializeComponent();
        WindowTheme.ApplyDarkFrame(this);
        EndpointText.Text = $"{profile.Host}:{profile.Port}";
        PreviousKeyText.Text = change.PreviousFingerprint;
        NewKeyText.Text = change.NewFingerprint;
    }

    private void Reject_Click(object sender, RoutedEventArgs e) => DialogResult = false;
    private void Accept_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
