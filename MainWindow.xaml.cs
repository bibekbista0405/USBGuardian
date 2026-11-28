using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace USBGuardian;

public partial class MainWindow : Window
{
    private bool _isLightTheme;
    private string? _selectedFolder;

    public MainWindow()
    {
        InitializeComponent();
        RefreshDrives();
    }

    private void RefreshDrives_Click(object sender, RoutedEventArgs e) => RefreshDrives();

    private void RefreshDrives()
    {
        try
        {
            var drives = DriveInfo.GetDrives()
                .Where(d => d.IsReady && d.DriveType == DriveType.Removable)
                .ToList();

            DriveCountText.Text = drives.Count.ToString();
            if (drives.Count == 0)
            {
                DriveStatusText.Text = "No removable drive detected";
                DriveDetailsText.Text = "Connect a USB drive, then select Refresh.";
                return;
            }

            var summary = drives.Select(d =>
                $"{d.Name.TrimEnd('\\')}  •  {FormatBytes(d.TotalSize - d.AvailableFreeSpace)} used / {FormatBytes(d.TotalSize)}");
            DriveStatusText.Text = $"{drives.Count} removable drive(s) detected";
            DriveDetailsText.Text = string.Join(Environment.NewLine, summary);
        }
        catch (Exception ex)
        {
            DriveStatusText.Text = "Drive scan unavailable";
            DriveDetailsText.Text = ex.Message;
        }
    }

    private void SelectFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select a folder to prepare for protection",
            Multiselect = false
        };

        if (dialog.ShowDialog() == true)
        {
            _selectedFolder = dialog.FolderName;
            SelectedFolderText.Text = _selectedFolder;
            ActivityText.Text = $"Folder selected: {_selectedFolder}. No files have been changed.";
        }
    }

    private void ToggleTheme_Click(object sender, RoutedEventArgs e)
    {
        var themePath = _isLightTheme ? "Themes/Dark.xaml" : "Themes/Light.xaml";
        var dictionary = new ResourceDictionary { Source = new Uri(themePath, UriKind.Relative) };
        Application.Current.Resources.MergedDictionaries.Clear();
        Application.Current.Resources.MergedDictionaries.Add(dictionary);
        _isLightTheme = !_isLightTheme;
        ActivityText.Text = $"Appearance changed to {(_isLightTheme ? "light" : "dark")} theme.";
    }

    private static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double size = Math.Max(0, bytes);
        var unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }
        return $"{size:0.##} {units[unit]}";
    }
}
