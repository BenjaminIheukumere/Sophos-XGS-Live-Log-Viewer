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
