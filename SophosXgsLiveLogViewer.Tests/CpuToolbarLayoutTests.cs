using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using SophosXgsLiveLogViewer.App;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.ViewModels;

namespace SophosXgsLiveLogViewer.Tests;

internal static class CpuToolbarLayoutTests
{
    // Reuse the existing STA/Application fixture; presenting only the toolbar avoids vault and SSH access.
    public static void Verify(MainWindow window)
    {
        var toolbar = window.InvestigationToolbar;
        var parent = (Border)toolbar.Parent;
        parent.Child = null;
        var host = new Window
        {
            WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize, Width = 1180, Height = 96,
            ShowInTaskbar = false, ShowActivated = false, Opacity = 0, Content = toolbar
        };
        var view = window.CpuView;
        static ApplianceCpuUsage Sample(int count, int tick = 0) => new(DateTimeOffset.UtcNow, 80,
            Enumerable.Range(0, count).Reverse().Select(i => new CpuCoreUsage($"cpu{i}", (i + tick) % 101)).ToArray());
        Rect Bounds(FrameworkElement element) => element.TransformToAncestor(toolbar)
            .TransformBounds(new Rect(element.RenderSize));
        void Layout()
        {
            host.UpdateLayout();
            host.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        }
        try
        {
            host.Show();
            Layout();
            Assert.Equal(Visibility.Collapsed, view.UsageStrip.Visibility);
            foreach (var width in new[] { 1180, 1366, 1680, 1920 })
            {
                host.Width = width;
                Layout();
                var filterBounds = Bounds(window.FilterEditor);
                foreach (var count in new[] { 0, 4, 24, 64, 256 })
                {
                    view.Update(Sample(count));
                    Layout();
                    Assert.Equal(filterBounds, Bounds(window.FilterEditor));
                    var controls = new FrameworkElement[] { window.FilterConnectorBox, window.FilterFieldBox,
                        window.FilterOperatorBox, window.FilterValueBox, window.AddFilterButton, window.ClearFiltersButton };
                    var right = filterBounds.Left;
                    foreach (var control in controls)
                    {
                        var rect = Bounds(control);
                        Assert.True(rect.Left >= right - 0.5 && rect.Right <= filterBounds.Right + 0.5);
                        Assert.True(rect.Width > 32 && rect.Height >= 24 && control.IsVisible && control.IsEnabled);
                        right = rect.Right;
                    }
                    Assert.True(right < Bounds(view.TotalChip).Left);
                    Assert.Equal("High", ((CpuUsageItem)view.TotalChip.Content).State);
                    Assert.All(toolbar.RowDefinitions, row => Assert.Equal(38, row.ActualHeight));
                    if (count >= 24)
                    {
                        Assert.Equal(Visibility.Visible, view.CoreButton.Visibility);
                        Assert.Empty(view.InlineCores.Items);
                        Assert.True(Bounds(view.CoreButton).Right <= toolbar.ActualWidth);
                    }
                    else if (width >= 1680)
                    {
                        Assert.Equal(Visibility.Collapsed, view.CoreButton.Visibility);
                        Assert.Equal(count, view.InlineCores.Items.Count);
                    }
                }
            }

            host.Width = 1180;
            Layout();
            view.CoreButton.IsChecked = true;
            Layout();
            Assert.True(view.CorePopup.IsOpen);
            Assert.Equal(256, view.CoreDetails.Items.Count);
            var last = (CpuUsageItem)view.CoreDetails.Items[255];
            Assert.Equal("C255", last.Label);
            Assert.True(view.CoreScroller.ScrollableHeight > 0);
            view.CoreScroller.ScrollToBottom();
            Layout();
            var offset = view.CoreScroller.VerticalOffset;
            Assert.True(offset > 0);
            view.Update(Sample(256, 1));
            Layout();
            Assert.Same(last, view.CoreDetails.Items[255]);
            Assert.Equal(54, last.UsagePercent);
            Assert.Equal(offset, view.CoreScroller.VerticalOffset);
            view.CoreButton.IsChecked = false;
            Layout();

            window.ClearFiltersButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.FilterFieldBox.Text = "Source IP";
            window.FilterValueBox.Text = "192.0.2.7";
            window.AddFilterButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var filter = Assert.IsType<FilterCondition>(Assert.Single(window.ActiveFiltersItemsControl.Items.Cast<object>()));
            Assert.Equal("src_ip", filter.Field);
            Assert.Equal("192.0.2.7", filter.Value);
            window.ClearFiltersButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Empty(window.ActiveFiltersItemsControl.Items);
            view.CoreButton.IsChecked = true;
            Layout();
            view.Clear();
            Layout();
            Assert.False(view.CorePopup.IsOpen);
            Assert.Equal(Visibility.Collapsed, view.UsageStrip.Visibility);
        }
        finally
        {
            view.Clear();
            host.Content = null;
            host.Close();
            parent.Child = toolbar;
        }
    }
}
