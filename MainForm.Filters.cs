using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DocterVPN_Window;

public sealed partial class MainForm
{
    private DataGridView _gridFilters = null!;
    private CheckedListBox _lstVpnNames = null!;
    private TextBox _txtSearch = null!;
    private Label _lblFilterCount = null!;
    private BindingList<VpnFilter> _filterView = new();
    private bool _filterColsConfigured;

    private TabPage BuildFiltersTab()
    {
        var page = new TabPage("Filters") { BackColor = Bg, ForeColor = Fg };
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            BackColor = Bg,
            SplitterDistance = 240
        };

        // ---- left: VPN names (rule groups) ----
        var left = new Panel { Dock = DockStyle.Fill, BackColor = PanelBg, Padding = new Padding(12) };
        var lblNames = new Label
        {
            Text = "VPN names (uncheck to disable a whole group)",
            Dock = DockStyle.Top,
            Height = 30,
            AutoEllipsis = true,
            ForeColor = Dim
        };
        _lstVpnNames = new CheckedListBox
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(247, 249, 247),
            ForeColor = Fg,
            CheckOnClick = true,
            IntegralHeight = false
        };
        _lstVpnNames.ItemCheck += OnVpnNameItemCheck;
        left.Controls.Add(_lstVpnNames);
        left.Controls.Add(lblNames);

        // ---- right: filter grid ----
        var right = new Panel { Dock = DockStyle.Fill, BackColor = Bg, Padding = new Padding(12) };

        _txtSearch = new TextBox
        {
            Dock = DockStyle.Top,
            BackColor = Color.FromArgb(247, 249, 247),
            ForeColor = Fg,
            PlaceholderText = "Search app name / package / server…"
        };
        _txtSearch.TextChanged += (_, _) => ApplyFilterSearch();

        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 40,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            BackColor = Bg
        };
        toolbar.Controls.Add(MakeSmallButton("Add filter", AddFilter));
        toolbar.Controls.Add(MakeSmallButton("Edit", EditSelectedFilter));
        toolbar.Controls.Add(MakeSmallButton("Duplicate", DuplicateSelectedFilter));
        toolbar.Controls.Add(MakeSmallButton("Delete", DeleteSelectedFilter));
        _lblFilterCount = new Label
        {
            AutoSize = true,
            ForeColor = Dim,
            Margin = new Padding(12, 10, 0, 0),
            Text = ""
        };
        toolbar.Controls.Add(_lblFilterCount);

        _gridFilters = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Color.FromArgb(247, 249, 247),
            GridColor = Color.FromArgb(222, 226, 222),
            BorderStyle = BorderStyle.None,
            ForeColor = Fg,
            EnableHeadersVisualStyles = false,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            ReadOnly = true,
            MultiSelect = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            DataSource = _filterView
        };
        _gridFilters.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(237, 240, 237);
        _gridFilters.ColumnHeadersDefaultCellStyle.ForeColor = Fg;
        _gridFilters.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9f, FontStyle.Bold);
        _gridFilters.ColumnHeadersHeight = 30;
        _gridFilters.DefaultCellStyle.BackColor = Color.FromArgb(247, 249, 247);
        _gridFilters.DefaultCellStyle.ForeColor = Fg;
        _gridFilters.DefaultCellStyle.SelectionBackColor = Color.FromArgb(214, 240, 223);
        _gridFilters.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(243, 246, 243);
        _gridFilters.CellDoubleClick += (_, _) => EditSelectedFilter(null, EventArgs.Empty);
        _gridFilters.KeyDown += (s, e) =>
        {
            if (e.KeyCode == Keys.Delete) { DeleteSelectedFilter(null, EventArgs.Empty); e.Handled = true; }
            if (e.KeyCode == Keys.Enter) { EditSelectedFilter(null, EventArgs.Empty); e.Handled = true; }
        };

        right.Controls.Add(_gridFilters);
        right.Controls.Add(toolbar);
        right.Controls.Add(_txtSearch);

        split.Panel1.Controls.Add(left);
        split.Panel2.Controls.Add(right);
        page.Controls.Add(split);
        return page;
    }

    private static Button MakeSmallButton(string text, EventHandler onClick)
    {
        var b = new Button
        {
            Text = text,
            Size = new Size(90, 28),
            Margin = new Padding(3, 5, 3, 0),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(240, 243, 240),
            ForeColor = Fg,
            Cursor = Cursors.Hand
        };
        b.FlatAppearance.BorderColor = Color.FromArgb(200, 205, 200);
        b.Click += onClick;
        return b;
    }

    internal void RefreshVpnNames()
    {
        _lstVpnNames.ItemCheck -= OnVpnNameItemCheck;
        _lstVpnNames.Items.Clear();
        foreach (var (name, count) in _store.GetVpnNames())
            _lstVpnNames.Items.Add($"{name}  ({count})", !_store.Settings.DisabledNames.Contains(name));
        _lstVpnNames.ItemCheck += OnVpnNameItemCheck;
    }

    private void OnVpnNameItemCheck(object? sender, ItemCheckEventArgs e)
    {
        // Defer: ItemCheck fires before the state changes.
        BeginInvoke(new Action(() =>
        {
            if (e.Index < 0 || e.Index >= _lstVpnNames.Items.Count) return;
            string label = _lstVpnNames.Items[e.Index].ToString()!;
            int paren = label.LastIndexOf("  (");
            string name = paren > 0 ? label[..paren] : label;
            if (e.NewValue == CheckState.Checked)
                _store.Settings.DisabledNames.Remove(name);
            else
                _store.Settings.DisabledNames.Add(name);
            SaveAndMaybeReconnect();
        }));
    }

    internal void RefreshFiltersGrid()
    {
        ApplyFilterSearch();
    }

    private void ApplyFilterSearch()
    {
        if (_gridFilters == null) return;
        string q = _txtSearch?.Text?.Trim() ?? "";
        IEnumerable<VpnFilter> src = _store.Base.Filters;
        if (q.Length > 0)
        {
            src = src.Where(f =>
                Contains(f.AppName, q) || Contains(f.Pkg1Name, q) || Contains(f.Pkg2Name, q) ||
                Contains(f.Pkg3Name, q) || Contains(f.Server, q));
        }
        var list = src.Take(20000).ToList();
        _filterView.RaiseListChangedEvents = false;
        _filterView.Clear();
        foreach (var f in list) _filterView.Add(f);
        _filterView.RaiseListChangedEvents = true;
        _filterView.ResetBindings();
        EnsureFilterColumns();
        _lblFilterCount.Text = $"{_filterView.Count:N0} rows" + (q.Length > 0 ? $" (filtered from {_store.Base.Filters.Count:N0})" : "");
    }

    // Auto-generated columns only appear once the binding list has items,
    // so header/visibility tweaks must run after the first population.
    private void EnsureFilterColumns()
    {
        if (_filterColsConfigured || _gridFilters.Columns.Count == 0) return;
        _filterColsConfigured = true;
        // Hide Order column (JSON-ignored anyway) and reorder for readability.
        foreach (DataGridViewColumn c in _gridFilters.Columns)
        {
            c.HeaderCell.Style.ForeColor = Fg;
            switch (c.Name)
            {
                case "Order": c.Visible = false; break;
                case "AppName": c.HeaderText = "VPN name"; c.FillWeight = 22; break;
                case "IsCustom": c.HeaderText = "Custom"; c.FillWeight = 7; break;
                case "Pkg1Name": c.HeaderText = "Package 1"; c.FillWeight = 22; break;
                case "Pkg2Name": c.HeaderText = "Package 2"; c.FillWeight = 22; break;
                case "Pkg3Name": c.HeaderText = "Package 3"; c.Visible = false; break;
                case "Proto": c.HeaderText = "Proto"; c.FillWeight = 8; break;
                case "Port": c.HeaderText = "Port"; c.FillWeight = 8; break;
                case "Server": c.HeaderText = "Server"; c.FillWeight = 20; break;
                case "ServerStrType": c.HeaderText = "S type"; c.FillWeight = 8; break;
                case "Wifi": c.HeaderText = "Wi-Fi"; c.FillWeight = 9; break;
                case "Mobile": c.HeaderText = "Mobile"; c.FillWeight = 9; break;
                case "Priority": c.HeaderText = "Prio"; c.FillWeight = 7; break;
            }
        }
    }

    private static bool Contains(string? s, string q) =>
        s != null && s.Contains(q, StringComparison.OrdinalIgnoreCase);

    private VpnFilter? SelectedFilter()
    {
        if (_gridFilters.SelectedRows.Count == 0) return null;
        return _gridFilters.SelectedRows[0].DataBoundItem as VpnFilter;
    }

    private void AddFilter(object? sender, EventArgs e)
    {
        var f = new VpnFilter
        {
            AppName = "NEW RULE",
            IsCustom = true,
            Priority = _store.Base.Filters.Count == 0 ? 0 : _store.Base.Filters.Max(x => x.Priority) + 1,
            Order = _store.Base.Filters.Count
        };
        if (EditFilterDialog(f))
        {
            _store.Base.Filters.Add(f);
            AfterFilterListChanged();
        }
    }

    private void EditSelectedFilter(object? sender, EventArgs e)
    {
        var f = SelectedFilter();
        if (f == null) return;
        if (EditFilterDialog(f))
            AfterFilterListChanged();
    }

    private void DuplicateSelectedFilter(object? sender, EventArgs e)
    {
        var f = SelectedFilter();
        if (f == null) return;
        var c = new VpnFilter
        {
            AppName = f.AppName + " (copy)",
            IsCustom = true,
            Mobile = f.Mobile,
            Pkg1Name = f.Pkg1Name,
            Pkg2Name = f.Pkg2Name,
            Pkg3Name = f.Pkg3Name,
            Port = f.Port,
            Priority = f.Priority,
            Proto = f.Proto,
            Server = f.Server,
            ServerStrType = f.ServerStrType,
            Wifi = f.Wifi,
            Order = _store.Base.Filters.Count
        };
        _store.Base.Filters.Add(c);
        AfterFilterListChanged();
    }

    private void DeleteSelectedFilter(object? sender, EventArgs e)
    {
        var f = SelectedFilter();
        if (f == null) return;
        var r = MessageBox.Show(this, $"Delete filter \"{f.AppName}\"?", Program.AppTitle,
            MessageBoxButtons.YesNo, MessageBoxIcon.Question);
        if (r != DialogResult.Yes) return;
        _store.Base.Filters.Remove(f);
        AfterFilterListChanged();
    }

    private bool EditFilterDialog(VpnFilter f)
    {
        using var dlg = new FilterEditDialog(f, _store);
        if (dlg.ShowDialog(this) != DialogResult.OK) return false;
        return true;
    }

    private void AfterFilterListChanged()
    {
        for (int i = 0; i < _store.Base.Filters.Count; i++) _store.Base.Filters[i].Order = i;
        RefreshAll();
        SaveAndMaybeReconnect();
    }
}
