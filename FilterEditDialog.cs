using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DocterVPN_Window;

/// <summary>Add/edit dialog for a single Anjeel-compatible VpnFilter.</summary>
public sealed class FilterEditDialog : Form
{
    private readonly VpnFilter _f;
    private readonly FilterStore _store;

    private TextBox _appName = null!;
    private TextBox _pkg1 = null!;
    private TextBox _pkg2 = null!;
    private TextBox _pkg3 = null!;
    private ComboBox _proto = null!;
    private TextBox _port = null!;
    private TextBox _server = null!;
    private ComboBox _serverType = null!;
    private ComboBox _wifi = null!;
    private ComboBox _mobile = null!;
    private NumericUpDown _priority = null!;
    private ComboBox _pkgPicker = null!;

    private static readonly string[] TriOptions = { "none", "allow", "deny" };

    public FilterEditDialog(VpnFilter f, FilterStore store)
    {
        _f = f;
        _store = store;
        Text = "Edit filter";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(560, 560);
        BackColor = Color.FromArgb(247, 249, 247);
        ForeColor = Color.FromArgb(53, 48, 49);
        Font = new Font("Segoe UI", 9f);

        int y = 14;
        _appName = AddRow("VPN name / label", f.AppName, ref y, 380);
        _pkgPicker = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDown,
            Width = 380,
            Location = new Point(170, y),
            BackColor = Color.White,
            ForeColor = ForeColor,
            Text = ""
        };
        _pkgPicker.SelectedIndexChanged += (_, _) =>
        {
            if (_pkg1 != null && _pkgPicker.SelectedItem is string pkg && !string.IsNullOrEmpty(pkg))
                _pkg1.Text = pkg;
        };
        Controls.Add(MakeLabel("Known package", ref y));
        Controls.Add(_pkgPicker);
        PopulatePackages();
        y += 30;

        _pkg1 = AddRow("Package 1 (pkg1Name)", f.Pkg1Name, ref y, 380);
        _pkg2 = AddRow("Package 2 (pkg2Name)", f.Pkg2Name ?? "", ref y, 380);
        _pkg3 = AddRow("Package 3 (pkg3Name)", f.Pkg3Name ?? "", ref y, 380);

        _proto = AddCombo("Protocol", new[] { "tcp", "udp", "any" }, f.Proto, ref y);
        _port = AddRow("Port (-1 = any)", f.Port.ToString(), ref y, 100);
        _server = AddRow("Server (IP/CIDR/host/*)", f.Server, ref y, 380);
        _serverType = AddCombo("Server type", new[] { "ip4", "host", "any" }, f.ServerStrType, ref y);
        _wifi = AddCombo("Wi-Fi action", TriOptions, f.Wifi, ref y);
        _mobile = AddCombo("Mobile action", TriOptions, f.Mobile, ref y);
        _priority = new NumericUpDown
        {
            Minimum = -100000, Maximum = 100000, Value = f.Priority,
            Location = new Point(170, y), Width = 100,
            BackColor = Color.White, ForeColor = ForeColor
        };
        Controls.Add(MakeLabel("Priority", ref y));
        Controls.Add(_priority);
        y += 34;

        var btnOk = new Button
        {
            Text = "OK", DialogResult = DialogResult.OK,
            Location = new Point(330, y), Size = new Size(100, 32),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(78, 169, 110), ForeColor = Color.White
        };
        var btnCancel = new Button
        {
            Text = "Cancel", DialogResult = DialogResult.Cancel,
            Location = new Point(440, y), Size = new Size(100, 32),
            FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(200, 205, 200), ForeColor = ForeColor
        };
        Controls.Add(btnOk);
        Controls.Add(btnCancel);
        AcceptButton = btnOk;
        CancelButton = btnCancel;

        btnOk.Click += (_, _) => Commit();
    }

    private void PopulatePackages()
    {
        try
        {
            var pkgs = _store.GetPackages();
            _pkgPicker.Items.Clear();
            _pkgPicker.Items.Add("");
            foreach (var p in pkgs.Take(20000)) _pkgPicker.Items.Add(p);
        }
        catch { }
    }

    private Label MakeLabel(string text, ref int y)
    {
        var l = new Label
        {
            Text = text, AutoSize = true,
            Location = new Point(14, y + 5), ForeColor = Color.FromArgb(126, 125, 122)
        };
        y += 30;
        return l;
    }

    private TextBox AddRow(string label, string value, ref int y, int width)
    {
        Controls.Add(MakeLabel(label, ref y));
        var t = new TextBox
        {
            Text = value ?? "",
            Location = new Point(170, y - 30),
            Width = width,
            BackColor = Color.White,
            ForeColor = ForeColor
        };
        Controls.Add(t);
        return t;
    }

    private ComboBox AddCombo(string label, string[] items, string value, ref int y)
    {
        Controls.Add(MakeLabel(label, ref y));
        var c = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDown,
            Location = new Point(170, y - 30),
            Width = 380,
            BackColor = Color.White,
            ForeColor = ForeColor,
            Text = value ?? ""
        };
        foreach (var i in items) c.Items.Add(i);
        c.SelectedItem = items.FirstOrDefault(i => string.Equals(i, value, StringComparison.OrdinalIgnoreCase)) ?? items[0];
        c.Text = value ?? items[0];
        Controls.Add(c);
        return c;
    }

    private void Commit()
    {
        _f.AppName = _appName.Text.Trim();
        _f.Pkg1Name = _pkg1.Text.Trim();
        _f.Pkg2Name = NullIfEmpty(_pkg2.Text);
        _f.Pkg3Name = NullIfEmpty(_pkg3.Text);
        _f.Proto = _proto.Text.Trim();
        _f.Port = int.TryParse(_port.Text.Trim(), out int p) ? p : -1;
        _f.Server = _server.Text.Trim();
        _f.ServerStrType = _serverType.Text.Trim();
        _f.Wifi = _wifi.Text.Trim();
        _f.Mobile = _mobile.Text.Trim();
        _f.Priority = (int)_priority.Value;
        _f.IsCustom = true;
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
