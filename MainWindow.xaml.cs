using System.IO;
using System.Windows;
using Microsoft.Win32;
using USBGuardian.Vault;
using USBGuardian.Activity;
using USBGuardian.UI;

namespace USBGuardian;

public partial class MainWindow : Window
{
    private bool _isLightTheme;
    private string? _selectedFolder;
    private readonly VaultService _vaultService = new();
    private readonly ActivityLog _activityLog = new();

    public MainWindow()
    {
        InitializeComponent();
        _vaultService.ProgressChanged += VaultService_ProgressChanged;
        RefreshDrives();
    }

    private void VaultService_ProgressChanged(object? sender, VaultProgressEventArgs e)
    {
        Dispatcher.Invoke(() =>
        {
            OperationProgress.Visibility = Visibility.Visible;
            OperationProgress.Value = e.Total == 0 ? 0 : (double)e.Current / e.Total * 100;
            ProgressText.Text = e.Message;
        });
    }

    private void RefreshDrives_Click(object sender, RoutedEventArgs e) => RefreshDrives();

    private void RefreshDrives()
    {
        try
        {
            var drives = DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Removable).ToList();
            DriveCountText.Text = drives.Count.ToString();
            if (drives.Count == 0)
            {
                DriveStatusText.Text = "No removable drive detected";
                DriveDetailsText.Text = "Connect a USB drive, then select Refresh.";
                VaultCountText.Text = "0";
                return;
            }
            DriveStatusText.Text = $"{drives.Count} removable drive(s) detected";
            DriveDetailsText.Text = string.Join(Environment.NewLine, drives.Select(d =>
                $"{d.Name.TrimEnd('\\')} • {FormatBytes(d.AvailableFreeSpace)} free / {FormatBytes(d.TotalSize)}"));
            VaultCountText.Text = drives.Sum(d => Directory.EnumerateFiles(d.RootDirectory.FullName, "*.ugvault", SearchOption.TopDirectoryOnly).Count()).ToString();
        }
        catch (Exception ex)
        {
            DriveStatusText.Text = "Drive scan unavailable";
            DriveDetailsText.Text = ex.Message;
        }
    }

    private async void SelectFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Select a folder to protect", Multiselect = false };
        if (dialog.ShowDialog() != true) return;
        _selectedFolder = dialog.FolderName;
        SelectedFolderText.Text = _selectedFolder;

        var pinDialog = new PinDialog(createMode: true) { Owner = this };
        if (pinDialog.ShowDialog() != true) return;

        var save = new SaveFileDialog
        {
            Title = "Choose where to save the encrypted vault",
            Filter = "USB Guardian Vault (*.ugvault)|*.ugvault",
            AddExtension = true,
            DefaultExt = ".ugvault",
            FileName = Path.GetFileName(_selectedFolder.TrimEnd(Path.DirectorySeparatorChar)) + ".ugvault"
        };
        if (save.ShowDialog() != true) return;

        try
        {
            SetBusy(true, "Preparing encrypted vault…");
            await _vaultService.LockFolderAsync(_selectedFolder, save.FileName, pinDialog.Pin);
            ActivityText.Text = $"Vault created and verified: {save.FileName}";
            await _activityLog.RecordAsync("Lock folder", "Success", save.FileName);
            ProgressText.Text = "Vault created successfully. Original folder cleanup completed.";
            OperationProgress.Value = 100;
            MessageBox.Show(this, "The vault was encrypted and verified. The original folder was removed after verification.",
                "USB Guardian", MessageBoxButton.OK, MessageBoxImage.Information);
            _selectedFolder = null;
            SelectedFolderText.Text = "No folder selected.";
            RefreshDrives();
        }
        catch (Exception ex)
        {
            ActivityText.Text = "Lock operation did not complete cleanly.";
            try { await _activityLog.RecordAsync("Lock folder", "Failed", save.FileName, ex.GetType().Name); } catch { }
            MessageBox.Show(this, ex.Message, "Lock operation", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally { SetBusy(false, "Ready."); }
    }

    private async void UnlockVault_Click(object sender, RoutedEventArgs e)
    {
        var open = new OpenFileDialog
        {
            Title = "Select a USB Guardian vault",
            Filter = "USB Guardian Vault (*.ugvault)|*.ugvault",
            CheckFileExists = true
        };
        if (open.ShowDialog() != true) return;

        var pinDialog = new PinDialog(createMode: false) { Owner = this };
        if (pinDialog.ShowDialog() != true) return;

        var destination = new OpenFolderDialog
        {
            Title = "Select an empty folder where files will be restored",
            Multiselect = false
        };
        if (destination.ShowDialog() != true) return;

        try
        {
            SetBusy(true, "Authenticating and restoring vault…");
            await _vaultService.UnlockVaultAsync(open.FileName, destination.FolderName, pinDialog.Pin);
            ActivityText.Text = $"Vault restored: {open.FileName}";
            await _activityLog.RecordAsync("Unlock vault", "Success", open.FileName);
            ProgressText.Text = $"Files restored to {destination.FolderName}";
            OperationProgress.Value = 100;
            MessageBox.Show(this, "Vault authenticated and restored successfully.", "USB Guardian",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ActivityText.Text = "Unlock operation failed; vault was not changed.";
            try { await _activityLog.RecordAsync("Unlock vault", "Failed", open.FileName, ex.GetType().Name); } catch { }
            MessageBox.Show(this, ex.Message, "Unlock operation", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally { SetBusy(false, "Ready."); }
    }

    private async void ActivityHistory_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var records = await _activityLog.ReadRecentAsync(100);
            var display = records.Count == 0 ? "No recorded operations yet." : string.Join(Environment.NewLine, records.Select(r => $"{r.TimestampUtc.ToLocalTime():g} | {r.Operation} | {r.Outcome} | {r.VaultFile ?? "—"} | {r.Detail ?? ""}"));
            MessageBox.Show(this, display, "USB Guardian — Activity History", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Activity History", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void SetBusy(bool busy, string message)
    {
        OperationProgress.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (!busy) OperationProgress.Value = 0;
        ProgressText.Text = message;
        IsEnabled = !busy;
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
        while (size >= 1024 && unit < units.Length - 1) { size /= 1024; unit++; }
        return $"{size:0.##} {units[unit]}";
    }
}
