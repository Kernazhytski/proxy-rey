using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace ProxyRey
{
    public sealed class Profile
    {
        public string ID { get; set; }
        public string Name { get; set; }
        public string Type { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string Link { get; set; }

        public string Address
        {
            get
            {
                if (String.IsNullOrEmpty(Host)) return "Импортированная ссылка";
                return (Host.Contains(":") ? "[" + Host + "]" : Host) + ":" + Port;
            }
        }
    }

    public sealed class Policy
    {
        public string Action { get; set; }
        public string ProxyID { get; set; }
        public Policy() { Action = "direct"; }
    }

    public sealed class ApplicationRule
    {
        public string Path { get; set; }
        public string Name { get; set; }
        public Policy Policy { get; set; }
        public bool Children { get; set; }
    }

    public sealed class Settings
    {
        public List<Profile> Profiles { get; set; }
        public List<ApplicationRule> Rules { get; set; }
        public Policy Default { get; set; }
        public string DefaultProxy { get; set; }
        public string TestProxy { get; set; }
        public bool ResumeTunnel { get; set; }
        public bool KillSwitch { get; set; }

        public Settings()
        {
            Profiles = new List<Profile>();
            Rules = new List<ApplicationRule>();
            Default = new Policy();
        }

        public Profile FindProfile(string id)
        {
            return Profiles.FirstOrDefault(p => p.ID == id);
        }

        public string Describe(Policy policy)
        {
            if (policy.Action == "block") return "Блокировать";
            if (policy.Action == "direct") return "Напрямую";
            Profile server = FindProfile(String.IsNullOrEmpty(policy.ProxyID) ? DefaultProxy : policy.ProxyID);
            return server == null ? "Выберите сервер" : server.Name;
        }
    }

    internal static class SettingsStore
    {
        private static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyRey");
        private static readonly string FileName = Path.Combine(Folder, "settings.dat");

        public static string Serialize(Settings settings)
        {
            return new JavaScriptSerializer().Serialize(settings);
        }

        public static Settings Load()
        {
            if (!File.Exists(FileName)) return new Settings();
            byte[] data = ProtectedData.Unprotect(File.ReadAllBytes(FileName), null, DataProtectionScope.CurrentUser);
            return new JavaScriptSerializer().Deserialize<Settings>(Encoding.UTF8.GetString(data));
        }

        public static void Save(Settings settings)
        {
            byte[] data = ProtectedData.Protect(Encoding.UTF8.GetBytes(Serialize(settings)), null, DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Folder);
            string temporary = Path.Combine(Folder, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllBytes(temporary, data);
                if (File.Exists(FileName)) File.Replace(temporary, FileName, null);
                else File.Move(temporary, FileName);
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }
    }
}
