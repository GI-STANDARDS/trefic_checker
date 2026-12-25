using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Principal;
using System.Windows.Forms;

namespace DocterVPN_Window;

public sealed partial class MainForm : Form
{
    private readonly FilterStore _store;
    private readonly WfpEngine _engine = new();
    private readonly bool _autoConnect;

    private Label _lblStatus = null!;
    private Button _btnConnect = null!;
    private TabControl _tabs = null!;

    private bool _connected;
    private bool _closing;

    private static readonly Color Bg = Color.FromArgb(229, 232, 229);
    private static readonly Color PanelBg = Color.FromArgb(255, 255, 255);
    private static readonly Color Accent = Color.FromArgb(78, 169, 110);
    private static readonly Color Green = Color.FromArgb(78, 169, 110);
    private static readonly Color Red = Color.FromArgb(224, 101, 95);
    private static readonly Color Fg = Color.FromArgb(53, 48, 49);
    private static readonly Color Dim = Color.FromArgb(126, 125, 122);

    public MainForm(string[] args)
    {
        _autoConnect = Array.IndexOf(args, "--connect") >= 0 || Array.IndexOf(args, "--autostart") >= 0;

        Text = Program.AppTitle;
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(1060, 700);
        MinimumSize = new Size(860, 560);
        BackColor = Bg;
        ForeColor = Fg;
        Font = new Font("Segoe UI", 9f);
        Icon = LoadIcon();

        string asset = Path.Combine(AppContext.BaseDirectory, "assets", "anjeel_filters.json");
        _store = new FilterStore(asset);

        BuildTabs();
        ApplySettingsToUi();
        RefreshAll();
        RefreshStatus();
        _engine.NetEvent += OnNetEvent;

        var statsTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        statsTimer.Tick += (_, _) => { if (_connected) RefreshStats(); };
        statsTimer.Start();

        Shown += (_, _) =>
        {
            // Auto-start on boot: the Run-key entry launches us unelevated,
            // so hand off to an elevated instance that connects automatically.
            if (_store.Settings.AutoStartOnBoot && !IsAdmin() &&
                Array.IndexOf(args, "--autostart") < 0 &&
                Array.IndexOf(args, "--connect") < 0)
            {
                if (RelaunchElevated("--autostart")) { Close(); return; }
            }
            if (_autoConnect) TryConnect();
        };
        FormClosing += OnFormClosing;
    }

    // -------------------- shell --------------------

    private void BuildTabs()
    {
        _tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 9f) };
        _tabs.TabPages.Add(BuildDashboardTab());
        _tabs.TabPages.Add(BuildFiltersTab());
        _tabs.TabPages.Add(BuildAppsTab());
        _tabs.TabPages.Add(BuildLogTab());
        _tabs.TabPages.Add(BuildTestTab());
        _tabs.TabPages.Add(BuildSettingsTab());
        Controls.Add(_tabs);
        _tabs.BringToFront();

        // CONNECT button overlaid on the right end of the tab strip,
        // shaped like a tab (rounded top corners).
        _btnConnect = new Button
        {
            Text = "CONNECT",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.White,
            ForeColor = Green,
            Font = _tabs.Font,
            Cursor = Cursors.Hand
        };
        _btnConnect.FlatAppearance.BorderSize = 0;
        _btnConnect.FlatAppearance.MouseOverBackColor = Color.FromArgb(235, 240, 235);
        _btnConnect.Click += (_, _) => { if (_connected) TryDisconnect(); else TryConnect(); };
        Controls.Add(_btnConnect);
        _btnConnect.BringToFront();
        _tabs.Resize += (_, _) => LayoutConnectButton();
        _tabs.HandleCreated += (_, _) => LayoutConnectButton();
        LayoutConnectButton();
    }

    private void UpdateConnectButton()
    {
        _btnConnect.Text = _connected ? "DISCONNECT" : "CONNECT";
        _btnConnect.ForeColor = _connected ? Red : Green;
    }

    private void LayoutConnectButton()
    {
        int headerH = _tabs.DisplayRectangle.Top;
        if (headerH < 20) headerH = 26;
        const int w = 112;
        int h = Math.Min(headerH - 4, 26);
        _btnConnect.SetBounds(_tabs.ClientSize.Width - w - 8, (headerH - h) / 2, w, h);
    }

    private static Icon LoadIcon()
    {
        try
        {
            string p = Path.Combine(AppContext.BaseDirectory, "assets", "icon.ico");
            if (File.Exists(p)) return new Icon(p);
        }
        catch { }
        return SystemIcons.Application;
    }

    // -------------------- connect / disconnect --------------------

    private void TryConnect()
    {
        if (_closing) return;

        var s = _store.Settings;
        if (!string.IsNullOrEmpty(s.Passcode) && !PromptPasscode()) return;

        if (!IsAdmin())
        {
            var r = MessageBox.Show(this,
                "Installing firewall rules requires Administrator rights.\n\nRestart DocterVPN as Administrator now?",
                Program.AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (r == DialogResult.Yes)
            {
                if (RelaunchElevated("--connect")) Close();
            }
            return;
        }

        try
        {
            _store.Recompile();
            _engine.Start(_store.Compiled, s.LoggingEnabled);
            _connected = true;
            UpdateConnectButton();
            _lblStatus.Text = "● CONNECTED — firewall rules active";
            _lblStatus.ForeColor = Green;
            RefreshStats();
        }
        catch (Exception ex)
        {
            _connected = false;
            MessageBox.Show(this, "Failed to start firewall:\n\n" + ex.Message,
                Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            RefreshStatus();
        }
    }

    private void TryDisconnect()
    {
        _engine.Stop();
        _connected = false;
        UpdateConnectButton();
        _lblStatus.Text = "○ Disconnected — no rules installed";
        _lblStatus.ForeColor = Dim;
        RefreshStats();
    }

    private void OnNetEvent(AccessLogEntry e)
    {
        if (IsDisposed) return;
        try
        {
            if (InvokeRequired) { BeginInvoke(new Action(() => OnNetEvent(e))); return; }
            AppendLogEntry(e);
        }
        catch { }
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        _closing = true;
        if (_connected) _engine.Stop();
        _engine.Dispose();
        _store.SaveSettings();
    }

    // -------------------- helpers --------------------

    internal static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        var p = new WindowsPrincipal(id);
        return p.IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static bool RelaunchElevated(string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Application.ExecutablePath,
                Arguments = args,
                Verb = "runas",
                UseShellExecute = true,
                WorkingDirectory = AppContext.BaseDirectory
            };
            Process.Start(psi);
            return true;
        }
        catch (Win32Exception) { return false; } // user declined UAC
    }

    internal void RefreshStatus()
    {
        UpdateConnectButton();
        if (_connected)
        {
            _lblStatus.Text = "● CONNECTED — firewall rules active";
            _lblStatus.ForeColor = Green;
        }
        else
        {
            _lblStatus.Text = "○ Disconnected — no rules installed";
            _lblStatus.ForeColor = Dim;
        }
        RefreshStats();
    }

    internal void RefreshStats()
    {
        Text = _connected ? Program.AppTitle + "  ●" : Program.AppTitle;
    }

    internal void RefreshAll()
    {
        ApplySettingsToUi();
        RefreshDashboard();
        RefreshFiltersGrid();
        RefreshVpnNames();
        RefreshAppsGrid();
        RefreshMappingsGrid();
        RefreshStats();
    }

    internal void ApplySettingsToUi()
    {
        var s = _store.Settings;
        Text = s.BrandName ?? Program.AppTitle;
    }

    internal void SaveAndMaybeReconnect()
    {
        _store.SaveSettings();
        if (_connected)
        {
            // Rules changed while connected: reinstall with the new rule set.
            try
            {
                _store.Recompile();
                _engine.Start(_store.Compiled, _store.Settings.LoggingEnabled);
                RefreshStats();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Failed to apply updated rules:\n\n" + ex.Message,
                    Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
        else
        {
            _store.Recompile();
            RefreshStats();
        }
    }

    internal FilterStore Store => _store;
    internal WfpEngine Engine => _engine;
    internal bool Connected => _connected;
}
