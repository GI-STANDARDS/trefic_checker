using System;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace DocterVPN_Window;

public sealed partial class MainForm
{
    private DataGridView _gridLog = null!;
    private readonly BindingList<AccessLogEntry> _logView = new();
    private const int MaxLogRows = 5000;

    private TabPage BuildLogTab()
    {
        var page = new TabPage("Access Log") { BackColor = Bg, ForeColor = Fg };
        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, Height = 40, FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false, BackColor = Bg
        };
        bar.Controls.Add(MakeSmallButton("Clear", (_, _) =>
        {
            _logView.Clear();
        }));
        bar.Controls.Add(MakeSmallButton("Export CSV…", (_, _) => ExportLogCsv()));
        bar.Controls.Add(MakeSmallButton("Open log file", (_, _) =>
        {
            if (File.Exists(Program.LogPath))
                System.Diagnostics.Process.Start("notepad.exe", Program.LogPath);
        }));
        bar.Controls.Add(new Label
        {
            Text = "Live WFP net events while connected (requires admin). Denied rows show the matched rule.",
            AutoSize = true, ForeColor = Dim, Margin = new Padding(14, 10, 0, 0)
        });

        _gridLog = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Color.FromArgb(247, 249, 247),
            GridColor = Color.FromArgb(222, 226, 222),
            BorderStyle = BorderStyle.None,
            ForeColor = Fg,
            EnableHeadersVisualStyles = false,
            AllowUserToAddRows = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            AutoGenerateColumns = false
        };
        AddLogColumn("Time", "Time", 18, "HH:mm:ss.fff");
        AddLogColumn("App", "App", 16);
        AddLogColumn("Proto", "Proto", 7);
        AddLogColumn("Remote", "Remote", 22);
        AddLogColumn("Port", "Port", 9);
        AddLogColumn("Action", "Action", 10);
        AddLogColumn("MatchedRule", "Matched rule", 18);
        _gridLog.DataSource = _logView;
        StyleGrid(_gridLog);
        BuildLogMenu();
        _gridLog.CellMouseClick += OnLogCellClick;

        page.Controls.Add(_gridLog);
        page.Controls.Add(bar);
        return page;
    }

    private void AddLogColumn(string name, string header, int fillWeight, string format = null)
    {
        var col = new DataGridViewTextBoxColumn
        {
            Name = name,
            HeaderText = header,
            DataPropertyName = name,
            FillWeight = fillWeight,
            ReadOnly = true
        };
        if (format != null) col.DefaultCellStyle.Format = format;
        _gridLog.Columns.Add(col);
    }

    private static void StyleGrid(DataGridView g)
    {
        g.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(237, 240, 237);
        g.ColumnHeadersDefaultCellStyle.ForeColor = Fg;
        g.DefaultCellStyle.BackColor = Color.FromArgb(247, 249, 247);
        g.DefaultCellStyle.ForeColor = Fg;
        g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(214, 240, 223);
        g.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(243, 246, 243);
    }

    private void AppendLogEntry(AccessLogEntry e)
    {
        _logView.Add(e);
        while (_logView.Count > MaxLogRows) _logView.RemoveAt(0);
        if (_gridLog.Rows.Count > 0)
            _gridLog.FirstDisplayedScrollingRowIndex = _gridLog.Rows.Count - 1;

        if (_store.Settings.LoggingEnabled)
        {
            try
            {
                Directory.CreateDirectory(Program.DataDir);
                File.AppendAllText(Program.LogPath,
                    $"{e.Time:yyyy-MM-dd HH:mm:ss.fff},{Csv(e.App)},{Csv(e.AppPath)},{e.Proto},{e.Remote},{e.Port},{e.Action},{Csv(e.MatchedRule)}\n");
            }
            catch { }
        }
    }

    private ContextMenuStrip _logMenu = null!;
    private int _userRuleSeq;

    private void BuildLogMenu()
    {
        _logMenu = new ContextMenuStrip { BackColor = Color.White, ForeColor = Fg };
        _logMenu.Items.Add("Allow this app (all traffic)", null, (_, _) => LogRuleApp(TriState.Allow));
        _logMenu.Items.Add("Deny this app (all traffic)", null, (_, _) => LogRuleApp(TriState.Deny));
        _logMenu.Items.Add(new ToolStripSeparator());
        _logMenu.Items.Add("Allow app → this server:port", null, (_, _) => LogRuleAppRemote(TriState.Allow));
        _logMenu.Items.Add("Deny app → this server:port", null, (_, _) => LogRuleAppRemote(TriState.Deny));
        _logMenu.Items.Add(new ToolStripSeparator());
        _logMenu.Items.Add("Copy connection details", null, (_, _) => CopyLogDetails());
    }

    private AccessLogEntry? SelectedLogEntry()
    {
        if (_gridLog.SelectedRows.Count == 0) return null;
        return _gridLog.SelectedRows[0].DataBoundItem as AccessLogEntry;
    }

    private void OnLogCellClick(object? sender, DataGridViewCellMouseEventArgs e)
    {
        if (e.Button != MouseButtons.Right || e.RowIndex < 0) return;
        _gridLog.ClearSelection();
        _gridLog.Rows[e.RowIndex].Selected = true;
        var entry = SelectedLogEntry();
        bool hasPath = entry != null && !string.IsNullOrEmpty(entry.AppPath);
        bool hasRemote = entry != null && System.Net.IPAddress.TryParse(entry.Remote, out _);
        _logMenu.Items[0].Enabled = hasPath;
        _logMenu.Items[1].Enabled = hasPath;
        _logMenu.Items[3].Enabled = hasPath && hasRemote && entry!.Port > 0;
        _logMenu.Items[4].Enabled = hasPath && hasRemote && entry!.Port > 0;
        _logMenu.Show(Cursor.Position);
    }

    /// <summary>Whole-app allow/deny via the Apps-tab policy store.</summary>
    private void LogRuleApp(TriState state)
    {
        var entry = SelectedLogEntry();
        if (entry == null || string.IsNullOrEmpty(entry.AppPath)) return;
        if (state == TriState.None) _store.Settings.AppPolicies.Remove(entry.AppPath);
        else _store.Settings.AppPolicies[entry.AppPath] = state;
        SaveAndMaybeReconnect();
        RefreshAppsGrid();
        MessageBox.Show(this,
            $"{(state == TriState.Allow ? "Allowed" : "Denied")}: {entry.App}\n{entry.AppPath}",
            Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    /// <summary>App → specific server:port rule, stored as a user Pre-Filter.</summary>
    private void LogRuleAppRemote(TriState state)
    {
        var entry = SelectedLogEntry();
        if (entry == null || string.IsNullOrEmpty(entry.AppPath)) return;
        if (!System.Net.IPAddress.TryParse(entry.Remote, out var ip) || entry.Port <= 0) return;

        string pkg = "user.rule." + (++_userRuleSeq).ToString("D4");
        if (!_store.Settings.ProcessMappings.TryGetValue(pkg, out var list))
            _store.Settings.ProcessMappings[pkg] = list = new List<string>();
        if (!list.Contains(entry.AppPath, StringComparer.OrdinalIgnoreCase))
            list.Add(entry.AppPath);

        string act = state == TriState.Allow ? "allow" : "deny";
        _store.Settings.PreFilters.Add(new VpnFilter
        {
            AppName = $"USER: {entry.App} → {entry.Remote}:{entry.Port}",
            IsCustom = true,
            Mobile = act,
            Wifi = act,
            Pkg1Name = pkg,
            Server = ip.ToString(),
            ServerStrType = "ip4",
            Port = entry.Port,
            Proto = string.Equals(entry.Proto, "udp", StringComparison.OrdinalIgnoreCase) ? "udp" : "tcp",
            Priority = 1000 + _userRuleSeq
        });
        SaveAndMaybeReconnect();
        RefreshMappingsGrid();
        MessageBox.Show(this,
            $"{(state == TriState.Allow ? "Allowed" : "Denied")}: {entry.App} → {entry.Remote}:{entry.Port}",
            Program.AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void CopyLogDetails()
    {
        var entry = SelectedLogEntry();
        if (entry == null) return;
        try
        {
            Clipboard.SetText($"{entry.Time:yyyy-MM-dd HH:mm:ss}  {entry.Action,-6}  {entry.App}  {entry.Proto}  {entry.Remote}:{entry.Port}  [{entry.MatchedRule}]  {entry.AppPath}");
        }
        catch { }
    }

    private static string Csv(string s) =>
        s.Contains(',') || s.Contains('"') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;

    private void ExportLogCsv()
    {
        using var dlg = new SaveFileDialog
        {
            Title = "Export access log",
            FileName = "doctervpn_log.csv",
            Filter = "CSV files (*.csv)|*.csv"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            using var w = new StreamWriter(dlg.FileName);
            w.WriteLine("Time,App,AppPath,Proto,Remote,Port,Action,MatchedRule");
            foreach (var e in _logView)
                w.WriteLine($"{e.Time:yyyy-MM-dd HH:mm:ss.fff},{Csv(e.App)},{Csv(e.AppPath)},{e.Proto},{e.Remote},{e.Port},{e.Action},{Csv(e.MatchedRule)}");
            MessageBox.Show(this, "Log exported.", Program.AppTitle);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Export failed:\n\n" + ex.Message, Program.AppTitle,
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
