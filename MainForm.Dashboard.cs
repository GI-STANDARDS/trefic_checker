using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace DocterVPN_Window;

public sealed partial class MainForm
{
    private CheckBox _chkBlockAll = null!;
    private CheckBox _chkInterface = null!;

    private TabPage BuildDashboardTab()
    {
        var page = new TabPage("Dashboard") { BackColor = Bg, ForeColor = Fg };
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20), AutoScroll = true };

        _lblStatus = new Label
        {
            AutoSize = true,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = Dim,
            Location = new Point(20, 10)
        };

        _chkBlockAll = new CheckBox
        {
            Text = "PANIC: block ALL traffic (ignore every allow rule)",
            AutoSize = true,
            ForeColor = Color.FromArgb(208, 80, 75),
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            Location = new Point(20, 140)
        };
        _chkBlockAll.CheckedChanged += (_, _) =>
        {
            _store.Settings.BlockAllOverride = _chkBlockAll.Checked;
            SaveAndMaybeReconnect();
        };

        _chkInterface = new CheckBox
        {
            Text = "Enforce Wi-Fi / Mobile profile (map to Ethernet / Wi-Fi / WWAN interface types)",
            AutoSize = true,
            ForeColor = Fg,
            Location = new Point(20, 172)
        };
        _chkInterface.CheckedChanged += (_, _) =>
        {
            _store.Settings.EnforceInterfaceProfile = _chkInterface.Checked;
            SaveAndMaybeReconnect();
        };

        // Button grid: 168px wide, 16px gap, two aligned rows.
        var btnRecompile = MakeButton("Recompile rules", new Point(20, 44), (_, _) => SaveAndMaybeReconnect());
        var btnImport = MakeButton("Import filters (.json)", new Point(204, 44), (_, _) => ImportFilters());
        var btnExport = MakeButton("Export filters (.json)", new Point(388, 44), (_, _) => ExportFilters());
        var btnReset = MakeButton("Reset to bundled filters", new Point(572, 44), (_, _) => ResetFilters());
        var btnFolder = MakeButton("Open data folder", new Point(20, 88), (_, _) =>
        {
            Directory.CreateDirectory(Program.DataDir);
            System.Diagnostics.Process.Start("explorer.exe", Program.DataDir);
        });
        var btnLog = MakeButton("Open access log", new Point(204, 88), (_, _) =>
        {
            if (File.Exists(Program.LogPath))
                System.Diagnostics.Process.Start("notepad.exe", Program.LogPath);
            else
                MessageBox.Show(this, "No access log yet.", Program.AppTitle);
        });

        var tip = new Label
        {
            Text = "Rules are applied to the Windows Filtering Platform at the ALE_CONNECT layer. " +
                   "Default policy is DENY: anything not explicitly allowed is blocked while connected. " +
                   "Android package names are mapped to Windows executables on the Apps tab.",
            AutoSize = true,
            ForeColor = Dim,
            MaximumSize = new Size(900, 0),
            Location = new Point(20, 224)
        };

        panel.Controls.AddRange(new Control[]
        {
            _lblStatus, _chkBlockAll, _chkInterface,
            btnRecompile, btnImport, btnExport, btnReset, btnFolder, btnLog, tip
        });
        page.Controls.Add(panel);
        return page;
    }

    private static Button MakeButton(string text, Point loc, EventHandler onClick)
    {
        var b = new Button
        {
            Text = text,
            Size = new Size(168, 34),
            Location = loc,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(240, 243, 240),
            ForeColor = Fg,
            Cursor = Cursors.Hand
        };
        b.FlatAppearance.BorderColor = Color.FromArgb(200, 205, 200);
        b.Click += onClick;
        return b;
    }

    internal void RefreshDashboard()
    {
        var s = _store.Settings;
        _chkBlockAll.Checked = s.BlockAllOverride;
        _chkInterface.Checked = s.EnforceInterfaceProfile;
    }

    private void ImportFilters()
    {
        using var dlg = new OpenFileDialog
        {
            Title = "Import Anjeel/DocterVPN filter JSON",
            Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            _store.ImportFilters(dlg.FileName);
            RefreshAll();
            SaveAndMaybeReconnect();
            MessageBox.Show(this, "Filters imported and compiled.", Program.AppTitle);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Import failed:\n\n" + ex.Message, Program.AppTitle,
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ExportFilters()
    {
        using var dlg = new SaveFileDialog
        {
            Title = "Export filters (Anjeel-compatible JSON)",
            FileName = "doctervpn_filters.json",
            Filter = "JSON files (*.json)|*.json"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            _store.ExportFilters(dlg.FileName);
            MessageBox.Show(this, "Exported to:\n" + dlg.FileName, Program.AppTitle);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Export failed:\n\n" + ex.Message, Program.AppTitle,
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ResetFilters()
    {
        var r = MessageBox.Show(this,
            "Delete the imported/user filter file and reload the bundled anjeel_filters.json?",
            Program.AppTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
        if (r != DialogResult.Yes) return;
        _store.ResetBaseFilters();
        RefreshAll();
        SaveAndMaybeReconnect();
    }
}
