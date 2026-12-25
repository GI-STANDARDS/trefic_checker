using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace DocterVPN_Window;

public sealed partial class MainForm
{
    private DataGridView _gridApps = null!;
    private DataGridView _gridMappings = null!;
    private TextBox _txtPkg = null!;
    private Label _lblMappingInfo = null!;

    private sealed class AppRow
    {
        public string Name { get; set; } = "";
        public string Path { get; set; } = "";
        public string Policy { get; set; } = "Inherit";
    }

    private sealed class MappingRow
    {
        public string Pkg { get; set; } = "";
        public string Exe { get; set; } = "";
    }

    private TabPage BuildAppsTab()
    {
        var page = new TabPage("Apps") { BackColor = Bg, ForeColor = Fg };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, BackColor = Bg };

        // ---- top: running processes ----
        var top = new Panel { Dock = DockStyle.Fill, BackColor = Bg, Padding = new Padding(12) };
        var lblTop = new Label
        {
            Text = "Running Windows apps — explicit Allow/Deny overrides Android JSON rules for that exe",
            Dock = DockStyle.Top, Height = 24, ForeColor = Dim
        };
        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, Height = 38, FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false, BackColor = Bg
        };
        bar.Controls.Add(MakeSmallButton("Refresh processes", (_, _) => RefreshAppsGrid()));
        bar.Controls.Add(MakeSmallButton("Set policy: Allow", (_, _) => SetSelectedPolicy(TriState.Allow)));
        bar.Controls.Add(MakeSmallButton("Set policy: Deny", (_, _) => SetSelectedPolicy(TriState.Deny)));
        bar.Controls.Add(MakeSmallButton("Clear policy", (_, _) => SetSelectedPolicy(TriState.None)));

        _gridApps = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Color.FromArgb(247, 249, 247),
            GridColor = Color.FromArgb(222, 226, 222),
            BorderStyle = BorderStyle.None,
            ForeColor = Fg,
            EnableHeadersVisualStyles = false,
            AllowUserToAddRows = false,
            ReadOnly = true,
            MultiSelect = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        _gridApps.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(237, 240, 237);
        _gridApps.ColumnHeadersDefaultCellStyle.ForeColor = Fg;
        _gridApps.DefaultCellStyle.BackColor = Color.FromArgb(247, 249, 247);
        _gridApps.DefaultCellStyle.ForeColor = Fg;
        _gridApps.DefaultCellStyle.SelectionBackColor = Color.FromArgb(214, 240, 223);
        _gridApps.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(243, 246, 243);
        _gridApps.Columns.Add("Name", "Process");
        _gridApps.Columns.Add("Path", "Executable path");
        _gridApps.Columns["Name"].DataPropertyName = "Name";
        _gridApps.Columns["Path"].DataPropertyName = "Path";
        var polCol = new DataGridViewComboBoxColumn
        {
            Name = "Policy", HeaderText = "Policy", FlatStyle = FlatStyle.Flat,
            DataPropertyName = "Policy",
            DataSource = new[] { "Inherit", "Allow", "Deny" }
        };
        _gridApps.Columns.Add(polCol);
        _gridApps.Columns["Name"].FillWeight = 18;
        _gridApps.Columns["Path"].FillWeight = 70;
        _gridApps.Columns["Policy"].FillWeight = 12;

        top.Controls.Add(_gridApps);
        top.Controls.Add(bar);
        top.Controls.Add(lblTop);

        // ---- bottom: Android package -> Windows exe mappings ----
        var bottom = new Panel { Dock = DockStyle.Fill, BackColor = PanelBg, Padding = new Padding(12) };
        var lblMap = new Label
        {
            Text = "Android package → Windows executable mappings (pkg1Name/pkg2Name/pkg3Name in filters)",
            Dock = DockStyle.Top, Height = 24, ForeColor = Dim
        };
        var mapBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, Height = 40, FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false, BackColor = PanelBg
        };
        _txtPkg = new TextBox
        {
            Width = 260, Height = 28, Margin = new Padding(3, 5, 3, 0),
            BackColor = Color.White, ForeColor = Fg,
            PlaceholderText = "Android package, e.g. com.tencent.ig"
        };
        mapBar.Controls.Add(_txtPkg);
        mapBar.Controls.Add(MakeSmallButton("Browse exe…", (_, _) => BrowseExeForMapping()));
        mapBar.Controls.Add(MakeSmallButton("Add mapping", (_, _) => AddMapping()));
        mapBar.Controls.Add(MakeSmallButton("Remove selected", (_, _) => RemoveMapping()));
        mapBar.Controls.Add(MakeSmallButton("Auto-suggest for selected app", (_, _) => AutoSuggestMapping()));
        _lblMappingInfo = new Label { AutoSize = true, ForeColor = Dim, Margin = new Padding(10, 10, 0, 0) };
        mapBar.Controls.Add(_lblMappingInfo);

        _gridMappings = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Color.FromArgb(247, 249, 247),
            GridColor = Color.FromArgb(222, 226, 222),
            BorderStyle = BorderStyle.None,
            ForeColor = Fg,
            EnableHeadersVisualStyles = false,
            AllowUserToAddRows = false,
            ReadOnly = true,
            MultiSelect = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        _gridMappings.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(237, 240, 237);
        _gridMappings.ColumnHeadersDefaultCellStyle.ForeColor = Fg;
        _gridMappings.DefaultCellStyle.BackColor = Color.FromArgb(247, 249, 247);
        _gridMappings.DefaultCellStyle.ForeColor = Fg;
        _gridMappings.DefaultCellStyle.SelectionBackColor = Color.FromArgb(214, 240, 223);
        _gridMappings.Columns.Add("Pkg", "Android package");
        _gridMappings.Columns.Add("Exe", "Windows executable");
        _gridMappings.Columns["Pkg"].DataPropertyName = "Pkg";
        _gridMappings.Columns["Exe"].DataPropertyName = "Exe";
        _gridMappings.Columns["Pkg"].FillWeight = 35;
        _gridMappings.Columns["Exe"].FillWeight = 65;

        bottom.Controls.Add(_gridMappings);
        bottom.Controls.Add(mapBar);
        bottom.Controls.Add(lblMap);

        split.Panel1.Controls.Add(top);
        split.Panel2.Controls.Add(bottom);
        split.SplitterDistance = 420;
        page.Controls.Add(split);
        return page;
    }

    internal void RefreshAppsGrid()
    {
        if (_gridApps == null) return;
        var rows = new List<AppRow>();
        foreach (var p in Process.GetProcesses())
        {
            string? path = null;
            try { path = p.MainModule?.FileName; } catch { }
            if (string.IsNullOrEmpty(path)) continue;
            string pol = "Inherit";
            if (_store.Settings.AppPolicies.TryGetValue(path, out var t))
                pol = t == TriState.Allow ? "Allow" : t == TriState.Deny ? "Deny" : "Inherit";
            rows.Add(new AppRow { Name = p.ProcessName, Path = path, Policy = pol });
        }
        _gridApps.DataSource = rows
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal void RefreshMappingsGrid()
    {
        if (_gridMappings == null) return;
        var rows = new List<MappingRow>();
        foreach (var kv in _store.Settings.ProcessMappings.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
            foreach (var exe in kv.Value)
                rows.Add(new MappingRow { Pkg = kv.Key, Exe = exe });
        _gridMappings.DataSource = rows;
        _lblMappingInfo.Text = $"{_store.Settings.ProcessMappings.Count} packages mapped";
    }

    private void SetSelectedPolicy(TriState state)
    {
        if (_gridApps.SelectedRows.Count == 0) return;
        if (_gridApps.SelectedRows[0].DataBoundItem is not AppRow row) return;
        switch (state)
        {
            case TriState.Allow: _store.Settings.AppPolicies[row.Path] = TriState.Allow; break;
            case TriState.Deny: _store.Settings.AppPolicies[row.Path] = TriState.Deny; break;
            default: _store.Settings.AppPolicies.Remove(row.Path); break;
        }
        row.Policy = state == TriState.Allow ? "Allow" : state == TriState.Deny ? "Deny" : "Inherit";
        _gridApps.Refresh();
        SaveAndMaybeReconnect();
    }

    private void AddMapping()
    {
        if (_txtPkg.Text.Trim().Length == 0)
        {
            MessageBox.Show(this, "Enter the Android package name first.", Program.AppTitle);
            _txtPkg.Focus();
            return;
        }
        BrowseExeForMapping();
    }

    private void BrowseExeForMapping()
    {
        using var dlg = new OpenFileDialog
        {
            Title = "Select Windows executable",
            Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
            AddMappingFor(dlg.FileName);
    }

    private void AddMappingFor(string exePath)
    {
        string pkg = _txtPkg.Text.Trim();
        if (pkg.Length == 0)
        {
            MessageBox.Show(this, "Enter the Android package name first.", Program.AppTitle);
            _txtPkg.Focus();
            return;
        }
        if (!_store.Settings.ProcessMappings.TryGetValue(pkg, out var list))
            _store.Settings.ProcessMappings[pkg] = list = new List<string>();
        if (!list.Contains(exePath, StringComparer.OrdinalIgnoreCase))
            list.Add(exePath);
        RefreshMappingsGrid();
        SaveAndMaybeReconnect();
    }

    private void AutoSuggestMapping()
    {
        // Pick the exe path from the selected running app and prompt for a package name.
        if (_gridApps.SelectedRows.Count == 0 || _gridApps.SelectedRows[0].DataBoundItem is not AppRow row)
        {
            MessageBox.Show(this, "Select a running app in the top grid first.", Program.AppTitle);
            return;
        }
        _txtPkg.Text = "";
        using var dlg = new PromptDialog("Android package name", "e.g. com.tencent.ig", row.Path);
        if (dlg.ShowDialog(this) == DialogResult.OK && dlg.Value.Trim().Length > 0)
        {
            _txtPkg.Text = dlg.Value.Trim();
            AddMappingFor(row.Path);
        }
    }

    private void RemoveMapping()
    {
        if (_gridMappings.SelectedRows.Count == 0) return;
        if (_gridMappings.SelectedRows[0].DataBoundItem is not MappingRow row) return;
        string pkg = row.Pkg, exe = row.Exe;
        if (pkg.Length == 0) return;
        if (_store.Settings.ProcessMappings.TryGetValue(pkg, out var list))
        {
            list.RemoveAll(x => string.Equals(x, exe, StringComparison.OrdinalIgnoreCase));
            if (list.Count == 0) _store.Settings.ProcessMappings.Remove(pkg);
        }
        RefreshMappingsGrid();
        SaveAndMaybeReconnect();
    }
}
