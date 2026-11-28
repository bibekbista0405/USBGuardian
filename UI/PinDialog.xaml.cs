using System.Windows;

namespace USBGuardian.UI;

public partial class PinDialog : Window
{
    public string Pin => PinBox.Password;
    public bool IsCreateMode { get; }

    public PinDialog(bool createMode)
    {
        InitializeComponent();
        IsCreateMode = createMode;
        Heading.Text = createMode ? "Create vault PIN" : "Unlock vault";
        ConfirmBox.Visibility = createMode ? Visibility.Visible : Visibility.Collapsed;
        ConfirmBox.ToolTip = "Confirm PIN";
    }

    private void Continue_Click(object sender, RoutedEventArgs e)
    {
        if (PinBox.Password.Length < 8 || PinBox.Password.Length > 128)
        {
            ErrorText.Text = "PIN must contain between 8 and 128 characters.";
            return;
        }
        if (IsCreateMode && PinBox.Password != ConfirmBox.Password)
        {
            ErrorText.Text = "The PIN entries do not match.";
            return;
        }
        DialogResult = true;
    }
}
