using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Globalization;

namespace ProxyRey
{
    internal sealed class AppEntry
    {
        public string Name { get; set; }
        public string Path { get; set; }
        public string Detail { get; set; }
        public bool Running { get; set; }
    }

    internal static class AppCatalog
    {
        private static readonly string WindowsApps = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";

        private static string RulePath(string path)
        {
            path = (path ?? "").Trim().Replace('/', '\\');
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) path = @"\\" + path.Substring(8);
            else if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) path = path.Substring(4);
            return path;
        }

        // Match the protected package path in the same way as the Windows core.
        // Keep the architecture, publisher and path to the executable exact.
        private static string PackageRuleKey(string path)
        {
            if (!path.StartsWith(WindowsApps, StringComparison.OrdinalIgnoreCase)) return null;
            int separator = path.IndexOf('\\', WindowsApps.Length);
            if (separator < 0 || separator == path.Length - 1) return null;
            string[] fields = path.Substring(WindowsApps.Length, separator - WindowsApps.Length).Split('_');
            if (fields.Length != 5 || fields[0].Length == 0 || fields[2].Length == 0 || fields[4].Length == 0) return null;
            string[] version = fields[1].Split('.');
            ushort part;
            if (version.Length != 4 || version.Any(v => !UInt16.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out part))) return null;
            fields[1] = "*";
            return WindowsApps + String.Join("_", fields) + path.Substring(separator);
        }

        public static Func<string, bool> ConfiguredPaths(IEnumerable<ApplicationRule> rules)
        {
            var exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var packages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in rules)
            {
                string path = RulePath(rule.Path);
                exact.Add(path);
                if (rule.Policy == null || rule.Policy.Action == "direct") continue;
                string key = PackageRuleKey(path);
                if (key != null) packages.Add(key);
            }
            return path =>
            {
                path = RulePath(path);
                return exact.Contains(path) || packages.Contains(PackageRuleKey(path));
            };
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int id);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int size);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        private static string ImagePath(int id)
        {
            IntPtr handle = OpenProcess(0x1000, false, id);
            if (handle == IntPtr.Zero) return null;
            try
            {
                var path = new StringBuilder(32768);
                int size = path.Capacity;
                return QueryFullProcessImageName(handle, 0, path, ref size) ? path.ToString() : null;
            }
            finally { CloseHandle(handle); }
        }

        public static List<AppEntry> Load()
        {
            var entries = new Dictionary<string, AppEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (Process proc in Process.GetProcesses())
            {
                using (proc)
                {
                    try
                    {
                        if (proc.SessionId == 0) continue;
                        string path = ImagePath(proc.Id);
                        if (String.Equals(Path.GetFileName(path), "ProxyRey.Core.exe", StringComparison.OrdinalIgnoreCase)) continue;
                        if (IsExecutable(path) && !entries.ContainsKey(path))
                        {
                            entries.Add(path, new AppEntry
                            {
                                Name = Path.GetFileNameWithoutExtension(path), Path = path,
                                Detail = "Запущено · " + path, Running = true
                            });
                        }
                    }
                    catch (InvalidOperationException) { }
                    catch (System.ComponentModel.Win32Exception) { }
                }
            }

            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType != null)
            {
                object shell = Activator.CreateInstance(shellType);
                try
                {
                    var folders = new[] { Environment.SpecialFolder.StartMenu, Environment.SpecialFolder.CommonStartMenu,
                        Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.CommonDesktopDirectory };
                    foreach (var folder in folders)
                    {
                        foreach (string shortcut in Shortcuts(Environment.GetFolderPath(folder)))
                        {
                            object link = null;
                            try
                            {
                                link = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcut });
                                string path = (string)link.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, link, null);
                                path = Environment.ExpandEnvironmentVariables(path ?? "");
                                if (!IsExecutable(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || !File.Exists(path)) continue;
                                AppEntry entry;
                                if (entries.TryGetValue(path, out entry))
                                {
                                    if (entry.Running && entry.Name == Path.GetFileNameWithoutExtension(path))
                                        entry.Name = Path.GetFileNameWithoutExtension(shortcut);
                                }
                                else
                                {
                                    entries.Add(path, new AppEntry
                                    {
                                        Name = Path.GetFileNameWithoutExtension(shortcut), Path = path, Detail = path
                                    });
                                }
                            }
                            catch (TargetInvocationException) { }
                            catch (COMException) { }
                            catch (ArgumentException) { }
                            finally { if (link != null) Marshal.FinalReleaseComObject(link); }
                        }
                    }
                }
                finally { Marshal.FinalReleaseComObject(shell); }
            }
            return entries.Values.OrderByDescending(a => a.Running).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }

        private static IEnumerable<string> Shortcuts(string root)
        {
            if (String.IsNullOrEmpty(root) || !Directory.Exists(root)) yield break;
            string[] shortcuts;
            string[] children;
            try
            {
                shortcuts = Directory.GetFiles(root, "*.lnk");
                children = Directory.GetDirectories(root);
            }
            catch (IOException) { yield break; }
            catch (UnauthorizedAccessException) { yield break; }
            foreach (string shortcut in shortcuts) yield return shortcut;
            foreach (string child in children)
            {
                FileAttributes attributes;
                try { attributes = File.GetAttributes(child); }
                catch (IOException) { continue; }
                catch (UnauthorizedAccessException) { continue; }
                if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                foreach (string shortcut in Shortcuts(child)) yield return shortcut;
            }
        }

        private static bool IsExecutable(string path)
        {
            return !String.IsNullOrEmpty(path) && Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase);
        }
    }
}
