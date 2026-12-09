using System;
using System.Drawing;
using System.IO;
using Forms = System.Windows.Forms;

namespace ProxyRey
{
    internal sealed class Tray : IDisposable
    {
        private readonly Forms.NotifyIcon icon;
        private readonly Forms.ContextMenuStrip menu;
        private readonly Forms.ToolStripMenuItem toggle;
        private readonly Icon idle, active;

        public Tray(Action open, Action connect, Action exit)
        {
            idle = ReadIcon("ProxyRey.IconIdle");
            active = ReadIcon("ProxyRey.Icon");
            menu = new Forms.ContextMenuStrip();
            menu.Items.Add(new Forms.ToolStripMenuItem("Открыть ProxyRey", null, delegate { open(); }));
            toggle = new Forms.ToolStripMenuItem("Подключить", null, delegate { connect(); });
            menu.Items.Add(toggle);
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add(new Forms.ToolStripMenuItem("Выход", null, delegate { exit(); }));
            icon = new Forms.NotifyIcon { Icon = idle, Text = "ProxyRey", ContextMenuStrip = menu, Visible = true };
            icon.MouseDoubleClick += delegate(object sender, Forms.MouseEventArgs args)
            {
                if (args.Button == Forms.MouseButtons.Left) open();
            };
            icon.BalloonTipClicked += delegate { open(); };
        }

        private static Icon ReadIcon(string resource)
        {
            using (Stream stream = typeof(Tray).Assembly.GetManifestResourceStream(resource))
            using (var source = new Icon(stream, new Size(32, 32)))
                return (Icon)source.Clone();
        }

        public void Update(bool running, string status, string action, bool enabled)
        {
            icon.Icon = running ? active : idle;
            icon.Text = "ProxyRey · " + status;
            toggle.Text = action;
            toggle.Enabled = enabled;
        }

        public void ReportStartupFailure(bool retrying)
        {
            string text = retrying ? "Туннель пока недоступен. ProxyRey продолжит попытки подключения."
                : "Туннель не восстановился. Откройте ProxyRey для подробностей.";
            icon.ShowBalloonTip(5000, "ProxyRey", text, Forms.ToolTipIcon.Warning);
        }

        public void Dispose()
        {
            icon.Visible = false;
            icon.Dispose();
            menu.Dispose();
            idle.Dispose();
            active.Dispose();
        }
    }
}
