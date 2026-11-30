using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using SophosXgsLiveLogViewer.App;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.Services;
using SophosXgsLiveLogViewer.App.ViewModels;

namespace SophosXgsLiveLogViewer.Tests;

public sealed class MainWindowColumnTests
{
    [Fact]
    public void Columns_TrackPopulatedFieldsAndPreservePickerChoicesAcrossSourcesModesAndClear()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            App.App? app = null;
            MainWindow? window = null;
            try
            {
                // Never show the window: no vault access, SSH connection or update request.
                app = new App.App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                // Drain Application.Startup before the production StartupUri is assigned by XAML.
                app.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
                app.InitializeComponent();
                window = new MainWindow();
                var grid = (DataGrid)window.FindName("LogGrid");
                grid.ItemsSource = (LogEntryCollection)window.DataContext;
                var source = (ComboBox)window.FindName("ActiveLogCombo");
                source.SelectedItem = LogDefinition.Find("firewall");

                Receive(window, "log_type=Firewall src_ip=192.0.2.10 dst_port=53 reason=\"\" message=\"-\"", "conntrack");
                Assert.Contains("src_ip", Keys(grid));
                Assert.DoesNotContain("reason", Keys(grid));
                Assert.DoesNotContain("message", Keys(grid));

                Receive(window, "log_type=Firewall src_ip=192.0.2.10 dst_port=53 reason=\"ACL decision unavailable\"", "conntrack");
                Assert.Contains("reason", Keys(grid));
                var picker = OpenPicker(window);
                ToggleColumn(picker, "src_ip", false);
                Assert.DoesNotContain("src_ip", Keys(grid));

                Receive(window, "log_type=Firewall src_ip=192.0.2.10 dst_port=53 message=\"New message\"", "conntrack");
                Assert.DoesNotContain("message", Keys(grid));

                Receive(window, "log_type=IDP log_component=IPS sig_id=1001 message=\"Test signature\"", "eventdb");
                source.SelectedItem = LogDefinition.Find("ips");
                SetDetailedMode(window, true);
                Assert.Contains("sig_id", Keys(grid));
                Assert.Contains("message", Keys(grid));
                Assert.DoesNotContain("dst_port", Keys(grid));

                source.SelectedItem = LogDefinition.Find("firewall");
                Receive(window, "log_type=Firewall src_ip=192.0.2.10 dst_port=53 message=\"Detail\"", "eventdb");
                Assert.Contains("src_ip", Keys(grid));
                SetDetailedMode(window, false);
                Assert.DoesNotContain("src_ip", Keys(grid));
                Assert.Contains("reason", Keys(grid));

                Call(window, "Clear_Click", window, new RoutedEventArgs());
                Receive(window, "log_type=Firewall src_ip=192.0.2.10 dst_port=53 reason=\"New session row\"", "conntrack");
                Assert.DoesNotContain("src_ip", Keys(grid));
                Assert.Contains("reason", Keys(grid));

                picker = OpenPicker(window);
                ((MenuItem)picker.Items[0]).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
                Assert.Contains("src_ip", Keys(grid));
                Assert.InRange(grid.Columns.Count, 1, 11);

                picker = OpenPicker(window);
                foreach (var item in picker.Items.OfType<MenuItem>().Where(item => item.IsChecked).ToArray())
                {
                    ToggleColumn(picker, (string)item.ToolTip, false);
                }
                Assert.Single(Keys(grid));
                Assert.Single(picker.Items.OfType<MenuItem>(), item => item.IsChecked);
                VerifyFlowUpdates(window, grid);
                VerifyWebFilter(window, grid, source);
                VerifyProfileEditorAndHostKeyDialog();
                CpuToolbarLayoutTests.Verify(window);
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                if (window is not null)
                {
                    Call(window, "DisposeLocalResources");
                    typeof(MainWindow).GetField("_shutdownCompleted", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(window, true);
                    window.Close();
                }
                app?.Shutdown();
            }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "Column integration test timed out.");
        if (failure is not null)
        {
            ExceptionDispatchInfo.Capture(failure).Throw();
        }
    }

    private static string[] Keys(DataGrid grid) => grid.Columns.Select(column => column.SortMemberPath).ToArray();

    private static void VerifyProfileEditorAndHostKeyDialog()
    {
        var profile = SshAuthenticationTests.KeyProfile(ec: true, encrypted: true);
        profile.ExpectedHostKeySha256 = SshHostKeyTrustTests.Fingerprint();
        profile.Password = "inactive test password";
        var editor = new ProfileEditorWindow(profile);
        try
        {
            var auth = (ComboBox)editor.FindName("AuthenticationModeBox");
            Assert.Equal("SSH private key", auth.SelectedItem);
            Assert.Equal(Visibility.Visible, ((Grid)editor.FindName("KeyPanel")).Visibility);
            Assert.Equal(Visibility.Collapsed, ((PasswordBox)editor.FindName("PasswordBox")).Visibility);
            Assert.Null(editor.FindName("HostKeyBox"));
            Assert.Null(editor.FindName("AdvancedShellBox"));
            Assert.Null(editor.FindName("SourceModeBox"));
            Assert.True(((Button)editor.FindName("SaveButton")).IsDefault);
            var saved = editor.ReadProfile();
            Assert.Empty(saved.Password);
            Assert.Equal(profile.PrivateKeyData, saved.PrivateKeyData);
            Assert.Equal(profile.PrivateKeyPassphrase, saved.PrivateKeyPassphrase);
            Assert.Equal(profile.ExpectedHostKeySha256, saved.ExpectedHostKeySha256);
            using (var authentication = SshAuthentication.Create(saved)) { }
            RenderReview(editor, "profile-private-key.png", 580, 610);
            auth.SelectedIndex = 0;
            Assert.Equal(Visibility.Collapsed, ((Grid)editor.FindName("KeyPanel")).Visibility);
            Assert.Equal(Visibility.Visible, ((PasswordBox)editor.FindName("PasswordBox")).Visibility);
            saved = editor.ReadProfile();
            Assert.Empty(saved.PrivateKeyData);
            Assert.Empty(saved.PrivateKeyPassphrase);
            Assert.Equal(profile.Password, saved.Password);
            Assert.NotEmpty(profile.PrivateKeyData);
            RenderReview(editor, "profile-password.png", 580, 610);
        }
        finally { editor.Close(); }

        var warning = new HostKeyChangedWindow(profile,
            new SshHostKeyChangedException(profile.ExpectedHostKeySha256, SshHostKeyTrustTests.Fingerprint()));
        try
        {
            Assert.Equal(profile.ExpectedHostKeySha256, ((TextBox)warning.FindName("PreviousKeyText")).Text);
            var buttons = ((StackPanel)warning.Content).Children.OfType<StackPanel>().Single().Children.OfType<Button>().ToArray();
            Assert.True(buttons[0].IsDefault);
            Assert.True(buttons[0].IsCancel);
            Assert.False(buttons[1].IsDefault);
            RenderReview(warning, "host-key-change.png", 640, 400);
        }
        finally { warning.Close(); }
    }

    private static void RenderReview(Window window, string filename, int width, int height)
    {
        var folder = Environment.GetEnvironmentVariable("SXLV_UI_REVIEW_DIR");
        if (string.IsNullOrEmpty(folder)) return;
        var content = (FrameworkElement)window.Content;
        content.Measure(new Size(width, height));
        content.Arrange(new Rect(0, 0, width, height));
        content.UpdateLayout();
        var visual = new System.Windows.Media.DrawingVisual();
        using (var drawing = visual.RenderOpen())
        {
            drawing.DrawRectangle(window.Background, null, new Rect(0, 0, width, height));
            drawing.DrawRectangle(new System.Windows.Media.VisualBrush(content), null, new Rect(0, 0, width, height));
        }
        var bitmap = new System.Windows.Media.Imaging.RenderTargetBitmap(width, height, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new System.Windows.Media.Imaging.PngBitmapEncoder();
        encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(folder);
        using var stream = File.Create(Path.Combine(folder, filename));
        encoder.Save(stream);
    }

    private static void VerifyFlowUpdates(MainWindow window, DataGrid grid)
    {
        Call(window, "Clear_Click", window, new RoutedEventArgs());
        var pause = (ToggleButton)window.FindName("PauseLiveScrollButton");
        var conditions = (ICollection<FilterCondition>)typeof(MainWindow)
            .GetField("_filterConditions", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(window)!;
        LogEntry Event(string kind, int id, bool replied) => SophosLogParser.ParseConntrackFastEvents(
            $"[{kind}] proto=udp orig-src=192.0.2.10 orig-dst=203.0.113.53 orig-sport=50001 orig-dport=53 {(replied ? "" : "[UNREPLIED]")} reply-src=203.0.113.53 reply-dst=192.0.2.10 id={id} startstamp=1800000000 policytype=0 fw_action=0", "ui-test").Single();
        void Push(LogEntry entry)
        {
            Call(window, "OnLogEntryReceived", entry);
            Call(window, "DrainPendingEntries");
        }

        var first = Event("NEW", 1, false);
        Push(first);
        pause.IsChecked = true;
        var reply = Event("UPDATE", 1, true);
        Push(reply);
        Assert.Same(first, Assert.Single(grid.Items.Cast<LogEntry>()));
        pause.IsChecked = false;
        Assert.Same(reply, Assert.Single(grid.Items.Cast<LogEntry>()));

        conditions.Add(new FilterCondition { Field = "log_subtype", Operator = "Equals", Value = "Unconfirmed" });
        Call(window, "RebuildVisibleRows");
        Assert.Empty(grid.Items);
        Push(Event("NEW", 2, false));
        Assert.Single(grid.Items);
        Push(Event("UPDATE", 2, true));
        Assert.Empty(grid.Items);

        Call(window, "OnLogEntryReceived", Event("NEW", 3, false));
        Call(window, "OnLogEntryReceived", Event("UPDATE", 3, true));
        Call(window, "DrainPendingEntries");
        Assert.Empty(grid.Items);
        conditions.Clear();
        Call(window, "RebuildVisibleRows");
        Assert.Equal(3, grid.Items.Count);
        Assert.All(grid.Items.Cast<LogEntry>(), entry => Assert.Equal(LogDisposition.Replied, entry.Disposition));

        grid.SelectedItem = reply;
        Call(window, "ShowRawLog_Click", window, new RoutedEventArgs());
        Assert.Equal("Raw log: " + reply.RawLine, ((TextBlock)window.FindName("StatusText")).Text);
    }

    private static void Receive(MainWindow window, string raw, string source)
    {
        Call(window, "OnLogEntryReceived", SophosLogParser.Parse(raw, source));
        Call(window, "DrainPendingEntries");
    }

    private static void VerifyWebFilter(MainWindow window, DataGrid grid, ComboBox source)
    {
        Call(window, "Clear_Click", window, new RoutedEventArgs());
        source.SelectedItem = LogDefinition.Find("web_filter");
        const string web = "log_type=\"Content Filtering\" log_component=HTTP log_subtype=Denied url=https://docs.example/a src_ip=192.0.2.1 dst_ip=203.0.113.5 dst_port=443 http_category=Education user_name=test reason=Policy web_policy=Default iap=13 fw_rule_id=30";
        Receive(window, web, "/log/awarrenhttp.log");
        Receive(window, "log_type=\"Content Filtering\" log_component=\"Web Content Policy\" log_subtype=Alert", "eventdb");
        Receive(window, web, "eventdb");
        foreach (var detailed in new[] { false, true, false })
        {
            SetDetailedMode(window, detailed);
            var entry = Assert.Single(grid.Items.Cast<LogEntry>());
            Assert.Equal(LogDisposition.Denied, entry.Disposition);
            Assert.Equal("docs.example", entry.Fields["domain"]);
            Assert.Contains("domain", Keys(grid));
            Assert.Contains("url", Keys(grid));
            Assert.InRange(grid.Columns.Count, 1, 11);
        }
        source.SelectedItem = LogDefinition.Find("web_content_policy");
        Assert.Equal("Alert", Assert.Single(grid.Items.Cast<LogEntry>()).Subtype);
        source.SelectedItem = LogDefinition.Find("web_filter");
        Receive(window, web.Replace("Denied", "Allowed"), "eventdb");
        Assert.Equal(2, grid.Items.Count);
    }

    private static ContextMenu OpenPicker(MainWindow window)
    {
        Call(window, "ColumnPicker_Click", window, new RoutedEventArgs());
        var menu = ((Button)window.FindName("ColumnPickerButton")).ContextMenu;
        menu.IsOpen = false;
        return menu;
    }

    private static void ToggleColumn(ContextMenu menu, string field, bool selected)
    {
        var item = menu.Items.OfType<MenuItem>().Single(item => Equals(item.ToolTip, field));
        item.IsChecked = selected;
        item.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
    }

    private static void SetDetailedMode(MainWindow window, bool detailed)
    {
        ((ToggleButton)window.FindName("StreamModeToggle")).IsChecked = detailed;
        Call(window, "StreamModeToggle_Click", window, new RoutedEventArgs());
    }

    private static void Call(MainWindow window, string method, params object[] arguments)
    {
        typeof(MainWindow).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(window, arguments);
    }
}
