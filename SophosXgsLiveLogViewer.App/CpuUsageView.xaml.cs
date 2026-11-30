using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using SophosXgsLiveLogViewer.App.Models;
using SophosXgsLiveLogViewer.App.ViewModels;

namespace SophosXgsLiveLogViewer.App;

public partial class CpuUsageView : UserControl
{
    public const double ChipWidth = 76;
    private readonly CpuUsageItem _total = new() { Label = "CPU" };
    private readonly ObservableCollection<CpuUsageItem> _cores = [];

    public CpuUsageView()
    {
        InitializeComponent();
        TotalChip.Content = _total;
    }

    public void Update(ApplianceCpuUsage usage)
    {
        _total.UsagePercent = usage.TotalUsagePercent;
        var previousCount = _cores.Count;
        var index = 0;
        foreach (var core in usage.Cores.OrderBy(core => CoreIndex(core.Name)))
        {
            if (index == _cores.Count) _cores.Add(new CpuUsageItem());
            _cores[index].Label = core.Name.StartsWith("cpu", StringComparison.OrdinalIgnoreCase)
                ? "C" + core.Name[3..] : core.Name;
            _cores[index++].UsagePercent = core.UsagePercent;
        }
        while (_cores.Count > index) _cores.RemoveAt(_cores.Count - 1);
        if (previousCount != index || UsageStrip.Visibility != Visibility.Visible)
        {
            UsageStrip.Visibility = Visibility.Visible;
            CoreButton.Content = $"{index} cores  \u25BE";
            UpdatePresentation();
        }
    }

    public void Clear()
    {
        CoreButton.IsChecked = false;
        InlineCores.ItemsSource = null;
        UsageStrip.Visibility = Visibility.Collapsed;
        _cores.Clear();
    }

    private void View_SizeChanged(object sender, SizeChangedEventArgs e) => UpdatePresentation();

    private void UpdatePresentation()
    {
        // Measure against our allocated grid cell, never against the desired width of the CPU list.
        var fits = _cores.Count * ChipWidth + TotalChip.Width <= ActualWidth;
        InlineCores.ItemsSource = fits ? _cores : null;
        CoreButton.Visibility = !fits && _cores.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (CoreButton.Visibility != Visibility.Visible) CoreButton.IsChecked = false;
    }

    private static int CoreIndex(string name) =>
        name.StartsWith("cpu", StringComparison.OrdinalIgnoreCase) && int.TryParse(name.AsSpan(3), out var index)
            ? index : int.MaxValue;

    private void CorePopup_Opened(object sender, EventArgs e)
    {
        CoreDetails.ItemsSource = _cores;
        CoreScroller.ScrollToHome();
        CoreScroller.Focus();
    }

    private void CorePopup_Closed(object sender, EventArgs e) => CoreDetails.ItemsSource = null;

    private void CoreScroller_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        CoreButton.IsChecked = false;
        CoreButton.Focus();
        e.Handled = true;
    }
}
