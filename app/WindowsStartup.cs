using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ProxyRey
{
    internal static class WindowsStartup
    {
        private const string TaskPrefix = "ProxyRey-";
        private const int TaskNotFound = unchecked((int)0x80070002);
        private const int TaskAlreadyRunningPolicyIgnoreNew = 2;
        public static string ExePath { get { return Assembly.GetExecutingAssembly().Location; } }
        public static string CurrentUserSid { get { using (var user = WindowsIdentity.GetCurrent()) return user.User.Value; } }
        public static bool Installed
        {
            get
            {
                string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ProxyRey", "ProxyRey.exe");
                return String.Equals(Path.GetFullPath(ExePath), path, StringComparison.OrdinalIgnoreCase);
            }
        }

        private static dynamic ConnectScheduler()
        {
            dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
            scheduler.Connect();
            return scheduler;
        }

        private static bool IsOwnTask(dynamic task)
        {
            dynamic actions = task.Definition.Actions;
            if ((int)actions.Count != 1) return false;
            dynamic action = actions.Item(1);
            return (int)action.Type == 0 &&
                String.Equals((string)action.Path, ExePath, StringComparison.OrdinalIgnoreCase) &&
                String.Equals((string)action.Arguments, "--autostart", StringComparison.Ordinal);
        }

        public static bool IsEnabled()
        {
            if (!Installed) return false;
            dynamic scheduler = ConnectScheduler();
            try
            {
                dynamic task = scheduler.GetFolder("\\").GetTask(TaskPrefix + CurrentUserSid);
                return IsOwnTask(task) && (bool)task.Enabled;
            }
            catch (COMException error) { if (error.HResult == TaskNotFound) return false; throw; }
        }

        public static void SetEnabled(bool enabled, string sid)
        {
            if (!Installed) throw new InvalidOperationException("Автозапуск доступен после установки ProxyRey.");
            sid = new SecurityIdentifier(sid).Value;
            string taskName = TaskPrefix + sid;
            dynamic scheduler = ConnectScheduler();
            dynamic folder = scheduler.GetFolder("\\");
            if (!enabled)
            {
                try
                {
                    if (IsOwnTask(folder.GetTask(taskName))) folder.DeleteTask(taskName, 0);
                }
                catch (COMException error) { if (error.HResult != TaskNotFound) throw; }
                return;
            }
            dynamic task = scheduler.NewTask(0);
            task.RegistrationInfo.Description = "Запуск ProxyRey в области уведомлений при входе в Windows";
            task.Principal.UserId = sid;
            task.Principal.LogonType = 3; // TASK_LOGON_INTERACTIVE_TOKEN
            task.Principal.RunLevel = 1; // TASK_RUNLEVEL_HIGHEST
            task.Settings.Enabled = true;
            task.Settings.ExecutionTimeLimit = "PT0S";
            task.Settings.DisallowStartIfOnBatteries = false;
            task.Settings.StopIfGoingOnBatteries = false;
            task.Settings.MultipleInstances = TaskAlreadyRunningPolicyIgnoreNew;
            dynamic trigger = task.Triggers.Create(9); // TASK_TRIGGER_LOGON
            trigger.UserId = sid;
            trigger.Enabled = true;
            dynamic action = task.Actions.Create(0); // TASK_ACTION_EXEC
            action.Path = ExePath;
            action.Arguments = "--autostart";
            action.WorkingDirectory = Path.GetDirectoryName(ExePath);
            folder.RegisterTaskDefinition(taskName, task, 6, sid, null, 3, null);
        }

        public static void RemoveInstalledTasks()
        {
            if (!Installed) return;
            dynamic folder = ConnectScheduler().GetFolder("\\");
            var matches = new List<string>();
            foreach (dynamic task in folder.GetTasks(0))
            {
                string name = task.Name;
                if (name.StartsWith(TaskPrefix, StringComparison.OrdinalIgnoreCase) && IsOwnTask(task))
                    matches.Add(name);
            }
            foreach (string name in matches)
            {
                try { folder.DeleteTask(name, 0); }
                catch (COMException error) { if (error.HResult != TaskNotFound) throw; }
            }
        }
    }
}
