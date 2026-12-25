using System;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using Microsoft.Win32;

namespace DocterVPN_Window;

public sealed partial class MainForm
{
    // -------------------- Filter Test tab --------------------

    private ComboBox _testApp = null!;
    private ComboBox _testProto = null!;
    private TextBox _testPort = null!;
    private TextBox _testRemote = null!;
    private ComboBox _testIface = null!;
    private Label _testResult = null!;

    private TabPage BuildTestTab()
    {
        var page = new TabPage("Filter Test") { BackColor = Bg, ForeColor = Fg };
        var p = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20), AutoScroll = true };

        int y = 16;
        p.Controls.Add(MakeFieldLabel("App / exe path (empty = any app)", ref y));
        _testApp = new ComboBox
        {
            Location = new Point(20, y), Width = 560,
            DropDownStyle = ComboBoxStyle.DropDown,
            BackColor = Color.White, ForeColor = Fg
        };
        p.Controls.Add(_testApp);
        var btnRefreshApps = MakeSmallButton("Refresh apps", (_, _) => PopulateTestApps());
        btnRefreshApps.Location = new Point(590, y - 2);
        p.Controls.Add(btnRefreshApps);
        y += 38;

        p.Controls.Add(MakeFieldLabel("Protocol", ref y));
        _testProto = new ComboBox
        {
            Location = new Point(20, y), Width = 120, DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Color.White, ForeColor = Fg
        };
        _testProto.Items.AddRange(new object[] { "tcp", "udp", "any" });
        _testProto.SelectedItem = "tcp";
        p.Controls.Add(_testProto);
        y += 38;

        p.Controls.Add(MakeFieldLabel("Remote port", ref y));
        _testPort = new TextBox
        {
            Location = new Point(20, y), Width = 120,
            BackColor = Color.White, ForeColor = Fg, Text = "443"
        };
        p.Controls.Add(_testPort);
        y += 38;

        p.Controls.Add(MakeFieldLabel("Remote IP (empty = any)", ref y));
        _testRemote = new TextBox
        {
            Location = new Point(20, y), Width = 300,
            BackColor = Color.White, ForeColor = Fg, Text = ""
        };
        p.Controls.Add(_testRemote);
        y += 38;

        p.Controls.Add(MakeFieldLabel("Interface", ref y));
        _testIface = new ComboBox
        {
            Location = new Point(20, y), Width = 160, DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Color.White, ForeColor = Fg
        };
        _testIface.Items.AddRange(new object[] { "Any", "Ethernet", "Wi-Fi", "WWAN (mobile)" });
        _testIface.SelectedIndex = 0;
        p.Controls.Add(_testIface);
        y += 48;

        var btn = MakeSmallButton("Test connection", RunFilterTest);
        btn.Location = new Point(20, y);
        btn.Size = new Size(140, 34);
        p.Controls.Add(btn);
        y += 48;

        _testResult = new Label
        {
            Location = new Point(20, y), AutoSize = false,
            Size = new Size(620, 200), ForeColor = Fg,
            Font = new Font("Consolas", 10f)
        };
        p.Controls.Add(_testResult);

        page.Controls.Add(p);
        PopulateTestApps();
        return page;
    }

    private static Label MakeFieldLabel(string text, ref int y)
    {
        var l = new Label
        {
            Text = text, AutoSize = true,
            Location = new Point(20, y), ForeColor = Color.FromArgb(126, 125, 122)
        };
        y += 26;
        return l;
    }

    private void PopulateTestApps()
    {
        var keep = _testApp.Text;
        _testApp.Items.Clear();
        _testApp.Items.Add("");
        foreach (var path in _store.Settings.ProcessMappings.Values.SelectMany(x => x).Distinct())
            _testApp.Items.Add(path);
        foreach (var row in _store.Settings.AppPolicies.Keys) _testApp.Items.Add(row);
        foreach (var p in Process.GetProcesses())
        {
            string? path = null;
            try { path = p.MainModule?.FileName; } catch { }
            if (!string.IsNullOrEmpty(path)) _testApp.Items.Add(path);
        }
        _testApp.Text = keep;
    }

    private void RunFilterTest(object? sender, EventArgs e)
    {
        string app = _testApp.Text.Trim();
        byte proto = _testProto.SelectedItem?.ToString() switch
        {
            "tcp" => (byte)6,
            "udp" => (byte)17,
            _ => (byte)0
        };
        int port = int.TryParse(_testPort.Text.Trim(), out int pt) ? pt : -1;
        string remote = _testRemote.Text.Trim();
        int iface = _testIface.SelectedIndex switch { 1 => 6, 2 => 71, 3 => 243, _ => 0 };

        _store.Recompile();
        var match = _store.Evaluate(app, proto, port, remote, iface);

        if (match == null)
        {
            _testResult.Text =
                "Result: DEFAULT POLICY → BLOCK (deny any access)\n\n" +
                "No allow/block rule matched this connection. Because the default\n" +
                "policy is DENY, the firewall would block it while connected.";
            _testResult.ForeColor = Color.FromArgb(208, 80, 75);
            return;
        }

        string action = match.Action == TriState.Allow ? "ALLOW" : "BLOCK";
        _testResult.ForeColor = match.Action == TriState.Allow
            ? Color.FromArgb(62, 140, 90)
            : Color.FromArgb(208, 80, 75);
        _testResult.Text =
            $"Result: {action}\n\n" +
            $"Matched rule : {match.SourceName}\n" +
            $"Stage        : {match.Stage}\n" +
            $"Priority     : {match.Priority}\n" +
            $"Action       : {(match.Action == TriState.Allow ? "allow" : "deny")}\n" +
            $"Proto        : {(match.IpProtocol == 6 ? "tcp" : match.IpProtocol == 17 ? "udp" : "any")}\n" +
            $"Port         : {(match.PortLow < 0 ? "any" : match.PortLow == match.PortHigh ? match.PortLow.ToString() : match.PortLow + "-" + match.PortHigh)}\n" +
            $"Remote       : {match.RemoteSpec}\n" +
            $"App          : {(string.IsNullOrEmpty(match.AppPath) ? "any" : match.AppPath)}\n" +
            $"Interface    : {(match.InterfaceType == 0 ? "any" : match.InterfaceType)}";
    }

    // -------------------- Settings tab --------------------

    private ComboBox _setBrand = null!;
    private CheckBox _setBlockAll = null!;
    private CheckBox _setIface = null!;
    private CheckBox _setLogging = null!;
    private CheckBox _setAutoStart = null!;

    private TabPage BuildSettingsTab()
    {
        var page = new TabPage("Settings") { BackColor = Bg, ForeColor = Fg };
        var p = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20), AutoScroll = true };

        int y = 16;
        p.Controls.Add(MakeFieldLabel("Brand name (window title)", ref y));
        _setBrand = new ComboBox
        {
            Location = new Point(20, y), Width = 380, DropDownStyle = ComboBoxStyle.DropDown,
            BackColor = Color.White, ForeColor = Fg
        };
        _setBrand.Items.AddRange(VpnSettings.BrandNames);
        p.Controls.Add(_setBrand);
        y += 44;

        p.Controls.Add(MakeFieldLabel("Default outbound policy", ref y));
        var lblPolicy = new Label
        {
            Text = "DENY — block everything not explicitly allowed (fixed for this build)",
            Location = new Point(20, y), AutoSize = true, ForeColor = Color.FromArgb(208, 80, 75)
        };
        p.Controls.Add(lblPolicy);
        y += 40;

        _setBlockAll = AddSettingsCheck(p, "Panic switch — block ALL traffic", ref y);
        _setIface = AddSettingsCheck(p, "Enforce Wi-Fi / Mobile interface profiles", ref y);
        _setLogging = AddSettingsCheck(p, "Write access events to CSV log", ref y);
        _setAutoStart = AddSettingsCheck(p, "Start VPN automatically on Windows logon", ref y);
        y += 10;

        var btnSave = MakeSmallButton("Save settings", (_, _) => SaveSettingsFromUi());
        btnSave.Location = new Point(20, y);
        btnSave.Size = new Size(140, 34);
        p.Controls.Add(btnSave);

        page.Controls.Add(p);
        LoadSettingsToUi();
        return page;
    }

    private CheckBox AddSettingsCheck(Panel p, string text, ref int y)
    {
        var c = new CheckBox
        {
            Text = text, AutoSize = true,
            Location = new Point(20, y), ForeColor = Fg
        };
        p.Controls.Add(c);
        y += 32;
        return c;
    }

    private void LoadSettingsToUi()
    {
        var s = _store.Settings;
        _setBrand.Text = s.BrandName;
        _setBlockAll.Checked = s.BlockAllOverride;
        _setIface.Checked = s.EnforceInterfaceProfile;
        _setLogging.Checked = s.LoggingEnabled;
        _setAutoStart.Checked = s.AutoStartOnBoot;
    }

    private void SaveSettingsFromUi()
    {
        var s = _store.Settings;
        s.BrandName = string.IsNullOrWhiteSpace(_setBrand.Text) ? Program.AppTitle : _setBrand.Text.Trim();
        s.BlockAllOverride = _setBlockAll.Checked;
        s.EnforceInterfaceProfile = _setIface.Checked;
        s.LoggingEnabled = _setLogging.Checked;
        s.AutoStartOnBoot = _setAutoStart.Checked;
        ApplySettingsToUi();
        ApplyAutoStart();
        _store.SaveSettings();
    }

    private void ApplyAutoStart()
    {
        const string runKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(runKey, writable: true);
            if (key == null) return;
            if (_store.Settings.AutoStartOnBoot)
                key.SetValue("DocterVPN_Window", $"\"{Application.ExecutablePath}\"");
            else
                key.DeleteValue("DocterVPN_Window", throwOnMissingValue: false);
        }
        catch { }
    }

    private bool PromptPasscode()
    {
        using var dlg = new PasscodeDialog(confirmOnly: true);
        if (dlg.ShowDialog(this) != DialogResult.OK) return false;
        if (dlg.Passcode != _store.Settings.Passcode)
        {
            MessageBox.Show(this, "Incorrect passcode.", Program.AppTitle,
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }
        return true;
    }
}
