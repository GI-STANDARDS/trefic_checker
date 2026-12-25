using System;
using System.Drawing;
using System.Windows.Forms;

namespace DocterVPN_Window;

/// <summary>Single-line text prompt dialog.</summary>
public sealed class PromptDialog : Form
{
    private readonly TextBox _txt;

    public string Value => _txt.Text;

    public PromptDialog(string title, string placeholder, string initial = "")
    {
        Text = title;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(420, 130);
        BackColor = Color.FromArgb(247, 249, 247);
        ForeColor = Color.FromArgb(53, 48, 49);
        Font = new Font("Segoe UI", 9f);

        _txt = new TextBox
        {
            Location = new Point(15, 15), Width = 390,
            BackColor = Color.White, ForeColor = ForeColor,
            Text = initial, PlaceholderText = placeholder
        };
        var btnOk = new Button
        {
            Text = "OK", DialogResult = DialogResult.OK,
            Location = new Point(215, 55), Size = new Size(90, 30),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(78, 169, 110), ForeColor = Color.White
        };
        var btnCancel = new Button
        {
            Text = "Cancel", DialogResult = DialogResult.Cancel,
            Location = new Point(315, 55), Size = new Size(90, 30),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(200, 205, 200), ForeColor = ForeColor
        };
        Controls.AddRange(new Control[] { _txt, btnOk, btnCancel });
        AcceptButton = btnOk;
        CancelButton = btnCancel;
    }
}

/// <summary>Passcode entry dialog. ConfirmOnly=true asks for the existing passcode.</summary>
public sealed class PasscodeDialog : Form
{
    private readonly TextBox _txt;
    private readonly TextBox _txtConfirm;
    private readonly Label _lblError;

    /// <summary>When true, only a single entry box is shown (used to verify the passcode).</summary>
    public bool ConfirmOnly { get; }
    public string Passcode => _txt.Text;

    public PasscodeDialog(bool confirmOnly = false)
    {
        ConfirmOnly = confirmOnly;
        Text = "Passcode";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(420, ConfirmOnly ? 140 : 190);
        BackColor = Color.FromArgb(247, 249, 247);
        ForeColor = Color.FromArgb(53, 48, 49);
        Font = new Font("Segoe UI", 9f);

        _txt = new TextBox
        {
            Location = new Point(15, 15), Width = 390,
            BackColor = Color.White, ForeColor = ForeColor,
            UseSystemPasswordChar = true
        };
        Controls.Add(_txt);

        int y = 55;
        if (!ConfirmOnly)
        {
            Controls.Add(new Label
            {
                Text = "Confirm:", Location = new Point(15, y + 4), AutoSize = true,
                ForeColor = Color.FromArgb(126, 125, 122)
            });
            _txtConfirm = new TextBox
            {
                Location = new Point(90, y), Width = 315,
                BackColor = Color.White, ForeColor = ForeColor,
                UseSystemPasswordChar = true
            };
            Controls.Add(_txtConfirm);
            y += 45;
        }
        else _txtConfirm = _txt;

        _lblError = new Label
        {
            Location = new Point(15, y + 4), AutoSize = true,
            ForeColor = Color.FromArgb(208, 80, 75)
        };
        Controls.Add(_lblError);

        var btnOk = new Button
        {
            Text = "OK", DialogResult = DialogResult.OK,
            Location = new Point(215, ClientSize.Height - 42), Size = new Size(90, 30),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(78, 169, 110), ForeColor = Color.White
        };
        var btnCancel = new Button
        {
            Text = "Cancel", DialogResult = DialogResult.Cancel,
            Location = new Point(315, ClientSize.Height - 42), Size = new Size(90, 30),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(200, 205, 200), ForeColor = ForeColor
        };
        Controls.Add(btnOk);
        Controls.Add(btnCancel);
        AcceptButton = btnOk;
        CancelButton = btnCancel;

        btnOk.Click += (_, _) =>
        {
            if (_txt.Text != _txtConfirm.Text)
            {
                _lblError.Text = "Passcodes do not match.";
                DialogResult = DialogResult.None;
            }
        };
    }
}
