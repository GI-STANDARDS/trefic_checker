using System;
using System.IO;
using System.Windows.Forms;

namespace DocterVPN_Window;

internal static class Program
{
    internal const string AppTitle = "DocterVPN[Window]";
    internal const string BrandAnjeel = "ANJEEL GAMING ";
    internal const string BrandAnti = "ANTI V3";
    internal const string BrandVpnSession = "NoRootFW";
    internal const string BrandDocter = "DocterVPN";

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(args));
    }

    internal static string DataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppTitle);

    internal static string SettingsPath => Path.Combine(DataDir, "settings.json");
    internal static string UserFiltersPath => Path.Combine(DataDir, "user_filters.json");
    internal static string LogPath => Path.Combine(DataDir, "access_log.csv");
}
