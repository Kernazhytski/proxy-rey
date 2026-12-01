using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyRey
{
    internal static class KillSwitch
    {
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport("ProxyReyGuardCtl.dll", ExactSpelling = true)]
        private static extern uint PrSetPolicy(ref Guid key, byte[] account, byte[] policy, uint size);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport("ProxyReyGuardCtl.dll", ExactSpelling = true)]
        private static extern uint PrRemoveAll();
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SetupOpenInfFile(string path, string infClass, uint style, IntPtr line);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupInstallServicesFromInfSection(IntPtr inf, string section, uint flags);
        [DllImport("setupapi.dll")]
        private static extern void SetupCloseInfFile(IntPtr inf);

        internal static int InstallDriver(bool install)
        {
            if (!Available) return 1;
            IntPtr inf = SetupOpenInfFile(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ProxyReyGuard.inf"), null, 2, IntPtr.Zero);
            if (inf == new IntPtr(-1)) return 1;
            try {
                if (!install && PrRemoveAll() != 0) return 1;
                return SetupInstallServicesFromInfSection(inf, install ? "Guard.Services" : "Guard.Remove.Services", 0) ? 0 : 1;
            } finally { SetupCloseInfFile(inf); }
        }

        internal static bool Available
        {
            get { return WindowsStartup.Installed && File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ProxyReyGuardCtl.dll")); }
        }

        private static uint Action(Policy rule)
        {
            if (rule != null && rule.Action == "direct") return 0;
            if (rule != null && (rule.Action == "proxy" || rule.Action == "block")) return 1;
            throw new InvalidDataException("Проверьте действие в правиле приложения.");
        }

        private static ushort VersionOffset(string path)
        {
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return 0;
            int slash = path.IndexOf('\\', root.Length);
            if (slash < 0) return 0;
            string[] name = path.Substring(root.Length, slash - root.Length).Split('_');
            if (name.Length != 5 || name[0].Length == 0 || name[2].Length == 0 || name[4].Length == 0) return 0;
            if (!Regex.IsMatch(name[1], @"^[0-9]{1,5}(\.[0-9]{1,5}){3}$") ||
                name[1].Split('.').Any(part => int.Parse(part) > 65535)) return 0;
            return checked((ushort)(root.Length + name[0].Length + 1));
        }

        internal static byte[] Encode(Settings settings)
        {
            if (settings.Rules.Count > 1024) throw new InvalidDataException("Поддерживается до 1024 правил.");
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var families = new Dictionary<string, bool>(StringComparer.Ordinal);
            using (var stream = new MemoryStream())
            using (var w = new BinaryWriter(stream))
            {
                w.Write(0x31524b50u);
                w.Write(0u);
                w.Write(settings.Rules.Count);
                w.Write(Action(settings.Default));
                foreach (var rule in settings.Rules)
                {
                    if (String.IsNullOrEmpty(rule.Path) || !Regex.IsMatch(rule.Path, @"^[A-Za-z]:\\") ||
                        !String.Equals(Path.GetExtension(rule.Path), ".exe", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Для защиты выберите локальный EXE на диске Windows.");
                    string path = Path.GetFullPath(rule.Path).ToUpperInvariant();
                    if (!seen.Add(path)) throw new InvalidDataException("В списке два правила для одного приложения.");
                    uint action = Action(rule.Policy);
                    ushort version = action == 1 ? VersionOffset(path) : (ushort)0;
                    if (version != 0)
                    {
                        string family = path.Substring(0, version) + path.Substring(path.IndexOf('_', version));
                        bool children;
                        if (families.TryGetValue(family, out children) && children != rule.Children)
                            throw new InvalidDataException("Согласуйте наследование в правилах для разных версий одного пакета.");
                        families[family] = rule.Children;
                    }
                    w.Write(checked((ushort)path.Length));
                    w.Write(version);
                    w.Write(action | (rule.Children ? 2u : 0u));
                    w.Write(Encoding.Unicode.GetBytes(path));
                    while ((stream.Position & 3) != 0) w.Write((byte)0);
                    if (stream.Length > 256 * 1024) throw new InvalidDataException("Список правил слишком велик.");
                }
                stream.Position = 4;
                w.Write((uint)stream.Length);
                return stream.ToArray();
            }
        }

        internal static void Apply(Settings settings)
        {
            if (!Available) throw new InvalidOperationException("Для защиты требуется установленная версия ProxyRey с подписанным драйвером.");
            string sid = WindowsStartup.CurrentUserSid;
            byte[] digest;
            using (var hash = SHA256.Create()) digest = hash.ComputeHash(Encoding.UTF8.GetBytes("ProxyRey.Guard/" + sid));
            Guid key = new Guid(digest.Take(16).ToArray());
            var descriptor = new RawSecurityDescriptor("D:(A;;CC;;;" + sid + ")");
            var account = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(account, 0);
            byte[] policy = settings.KillSwitch ? Encode(settings) : new byte[0];
            uint result = PrSetPolicy(ref key, account, policy, (uint)policy.Length);
            if (result == 1062) throw new InvalidOperationException("Windows ещё не загрузила драйвер защиты. После установки он загружается при перезагрузке компьютера.");
            if (result != 0) throw new Win32Exception((int)result, "Windows не применила защиту (0x" + result.ToString("X8") + ").");
        }
    }
}
