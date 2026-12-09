using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;

namespace ProxyRey
{
    internal static class Program
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);

        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length != 0 && (args[0] == "--register-autostart" || args[0] == "--unregister-autostart"))
            {
                try
                {
                    if (args[0] == "--register-autostart" && args.Length == 2) WindowsStartup.SetEnabled(true, args[1]);
                    else if (args[0] == "--unregister-autostart" && args.Length == 1) WindowsStartup.RemoveInstalledTasks();
                    else return 2;
                    return 0;
                }
                catch { return 1; }
            }
            var application = new Application();
            application.Resources.MergedDictionaries.Add(UI.Xaml<ResourceDictionary>("ProxyRey.Theme"));
            if (args.Length == 2 && args[0] == "--render")
            {
                var sample = DemoSettings();
                var preview = new MainScreen(sample);
                Render(preview.Window, args[1]);
                return 0;
            }

            bool atLogon = args.Contains("--autostart");
            string instanceName = "Local\\ProxyRey.Desktop." + WindowsStartup.CurrentUserSid;
            bool first;
            using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, instanceName + ".Show"))
            using (var instance = new Mutex(false, instanceName, out first))
            {
                if (!first)
                {
                    if (!atLogon) show.Set();
                    return 0;
                }
                return RunDesktop(application, show, atLogon);
            }
        }

        private static int RunDesktop(Application application, EventWaitHandle show, bool atLogon)
        {
            SetCurrentProcessExplicitAppUserModelID("ProxyRey.Desktop");
            Settings settings;
            try { settings = SettingsStore.Load(); }
            catch (Exception error)
            {
                MessageBox.Show("Windows не смогла прочитать настройки. " + error.Message, "ProxyRey", MessageBoxButton.OK, MessageBoxImage.Error);
                return 1;
            }
            var screen = new MainScreen(settings);
            application.MainWindow = screen.Window;
            application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            screen.EnableTray();
            application.SessionEnding += delegate { screen.PrepareForShutdown(); };
            application.Exit += delegate { screen.Dispose(); };
            var reveal = ThreadPool.RegisterWaitForSingleObject(show, delegate
            {
                application.Dispatcher.BeginInvoke(new Action(screen.Reveal));
            }, null, Timeout.Infinite, false);
            application.Startup += async delegate
            {
                if (!atLogon) screen.Reveal();
                await screen.RestoreAsync();
            };
            try { return application.Run(); }
            finally { reveal.Unregister(null); }
        }

        private static Settings DemoSettings()
        {
            var settings = new Settings { DefaultProxy = "demo" };
            settings.Profiles.Add(new Profile { ID = "demo", Name = "Берлин", Type = "socks5", Host = "proxy.example", Port = 1080 });
            settings.Rules.Add(new ApplicationRule { Name = "Codex", Path = @"C:\Apps\Codex\codex.exe", Children = true, Policy = new Policy { Action = "proxy" } });
            settings.Rules.Add(new ApplicationRule { Name = "PowerShell", Path = @"C:\Program Files\PowerShell\7\pwsh.exe", Policy = new Policy { Action = "direct" } });
            return settings;
        }

        private static void Render(Window window, string output)
        {
            var root = (FrameworkElement)window.Content;
            var size = new Size(window.Width, window.Height);
            root.Measure(size);
            root.Arrange(new Rect(size));
            root.UpdateLayout();
            var bitmap = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
            var wrapper = new DrawingVisual();
            using (DrawingContext drawing = wrapper.RenderOpen())
            {
                drawing.DrawRectangle(UI.Resource<Brush>("Canvas"), null, new Rect(size));
                drawing.DrawRectangle(new VisualBrush(root)
                {
                    Viewbox = new Rect(size), ViewboxUnits = BrushMappingMode.Absolute,
                    Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top
                }, null, new Rect(size));
            }
            bitmap.Render(wrapper);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bitmap));
            using (var stream = File.Create(output)) png.Save(stream);
        }
    }

    internal sealed class MainScreen : IDisposable
    {
        private static readonly Regex terminalFormatting = new Regex(@"\x1B\[[0-?]*[ -/]*[@-~]", RegexOptions.Compiled);
        private Settings settings;
        private readonly StackPanel rows;
        private readonly Button rulesNav, serversNav, add, connect, apply;
        private readonly TextBlock pageTitle, pageDetail, statusTitle, statusDetail;
        private readonly Ellipse statusDot;
        private readonly List<string> logs = new List<string>();
        private readonly List<string> tunnelLog = new List<string>();
        private readonly Dictionary<string, string> lastProbe = new Dictionary<string, string>();
        private readonly HashSet<string> probing = new HashSet<string>();
        private CoreClient core;
        private CoreClient starting;
        private Tray tray;
        private CancellationTokenSource restore;
        private TaskCompletionSource<bool> transition;
        private bool tunnelIPv6 = true;
        private bool serversPage, pendingChanges, quitting;
        private bool busy { get { return transition != null; } }
        private string fault;
        private int revision;
        public Window Window { get; private set; }

        public MainScreen(Settings settings)
        {
            this.settings = settings;
            Window = UI.Xaml<Window>("ProxyRey.Shell");
            rows = Find<StackPanel>("ContentRows");
            rulesNav = Find<Button>("RulesNav");
            serversNav = Find<Button>("ServersNav");
            add = Find<Button>("AddButton");
            connect = Find<Button>("ConnectButton");
            apply = Find<Button>("ApplyButton");
            pageTitle = Find<TextBlock>("PageTitle");
            pageDetail = Find<TextBlock>("PageDetail");
            statusTitle = Find<TextBlock>("StatusTitle");
            statusDetail = Find<TextBlock>("StatusDetail");
            statusDot = Find<Ellipse>("StatusDot");
            rulesNav.Click += delegate { serversPage = false; Refresh(); };
            serversNav.Click += delegate { serversPage = true; Refresh(); };
            add.Click += delegate { if (serversPage) EditProfile(null); else EditRule(null); };
            connect.Click += async delegate { await ToggleConnectionAsync(); };
            apply.Click += async delegate { await RestartAsync(); };
            Find<Button>("Preferences").Click += delegate { ShowPreferences(); };
            Find<Button>("Diagnostics").Click += delegate { ShowDiagnostics(); };
            Window.Closing += OnClosing;
            Refresh();
        }

        public void EnableTray()
        {
            tray = new Tray(Reveal, async delegate { await ToggleConnectionAsync(); }, async delegate { await QuitAsync(); });
            RefreshStatus();
        }

        public void Reveal()
        {
            if (quitting) return;
            Window.Show();
            if (Window.WindowState == WindowState.Minimized) Window.WindowState = WindowState.Normal;
            Window.Activate();
        }

        private T Find<T>(string name) { return (T)Window.FindName(name); }

        private void Refresh()
        {
            rulesNav.Style = UI.Resource<Style>(serversPage ? "Nav" : "NavActive");
            serversNav.Style = UI.Resource<Style>(serversPage ? "NavActive" : "Nav");
            pageTitle.Text = serversPage ? "Прокси-серверы" : "Правила приложений";
            pageDetail.Text = serversPage ? "Добавьте сервер, проверьте соединение и назначьте его приложениям."
                : "Задайте маршрут для приложений и всех остальных программ.";
            add.Content = serversPage ? "+ Добавить сервер" : "+ Добавить приложение";
            rows.Children.Clear();
            if (serversPage) BuildServers();
            else BuildRules();
            RefreshStatus();
        }

        private void BuildRules()
        {
            var fallback = new StackPanel();
            fallback.Children.Add(UI.Text("Остальные приложения", "Section"));
            fallback.Children.Add(UI.Hint("Действие для программ без собственного или унаследованного правила."));
            var fields = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
            fallback.Children.Add(fields);
            var policy = new PolicyFields(fields, settings, settings.Default, true);
            policy.Changed += delegate { Commit(delegate { settings.Default = policy.Value; }, false); };
            rows.Children.Add(UI.Card(fallback, 20));

            if (settings.Rules.Count == 0)
            {
                var empty = new StackPanel();
                empty.Children.Add(UI.Text("Пока нет правил", "Section"));
                empty.Children.Add(UI.Hint(settings.Profiles.Count == 0
                    ? "Добавьте прокси-сервер, затем выберите программу из списка."
                    : "Выберите приложение из запущенных программ или укажите файл .exe."));
                var first = UI.Button(settings.Profiles.Count == 0 ? "Добавить сервер" : "Выбрать приложение",
                    delegate { if (settings.Profiles.Count == 0) EditProfile(null); else EditRule(null); });
                first.Margin = new Thickness(0, 13, 0, 0);
                first.HorizontalAlignment = HorizontalAlignment.Left;
                empty.Children.Add(first);
                rows.Children.Add(UI.Card(empty));
                return;
            }

            foreach (ApplicationRule rule in settings.Rules)
            {
                var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                actions.Children.Add(UI.Badge(settings.Describe(rule.Policy), rule.Policy.Action));
                AddRowButton(actions, "Изменить", delegate { EditRule(rule); });
                AddRowButton(actions, "Удалить", delegate
                {
                    if (Confirm("Удалить правило для «" + rule.Name + "»?"))
                        Commit(delegate { settings.Rules.Remove(rule); });
                });
                var row = MakeRow(rule.Name, rule.Path, actions);
                if (rule.Children)
                {
                    var child = UI.Hint("Включая дочерние процессы");
                    ((StackPanel)row.Children[1]).Children.Add(child);
                }
                rows.Children.Add(UI.Card(row));
            }
        }

        private void BuildServers()
        {
            if (settings.Profiles.Count == 0)
            {
                var empty = new StackPanel();
                empty.Children.Add(UI.Text("Пока нет серверов", "Section"));
                empty.Children.Add(UI.Hint("Введите адрес вашего сервера или вставьте готовую ссылку подключения."));
                rows.Children.Add(UI.Card(empty));
                return;
            }
            foreach (Profile profile in settings.Profiles)
            {
                var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                bool main = settings.DefaultProxy == profile.ID;
                if (main) actions.Children.Add(UI.Badge("Основной", "proxy"));
                else AddRowButton(actions, "Сделать основным", delegate { Commit(delegate { settings.DefaultProxy = profile.ID; }); });
                Button test = AddRowButton(actions, probing.Contains(profile.ID) ? "Проверка…" : "Проверить", async delegate { await TestProfileAsync(profile); });
                test.IsEnabled = !probing.Contains(profile.ID);
                AddRowButton(actions, "Изменить", delegate { EditProfile(profile); });
                AddRowButton(actions, "Удалить", delegate { DeleteProfile(profile); });
                var row = MakeRow(profile.Name, profile.Type.ToUpperInvariant() + " · " + profile.Address, actions);
                string probe;
                if (lastProbe.TryGetValue(profile.ID, out probe)) ((StackPanel)row.Children[1]).Children.Add(UI.Hint(probe));
                rows.Children.Add(UI.Card(row));
            }
        }

        private static DockPanel MakeRow(string name, string detail, StackPanel actions)
        {
            var row = new DockPanel();
            DockPanel.SetDock(actions, Dock.Right);
            row.Children.Add(actions);
            var summary = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
            var title = UI.Text(name, null, 16);
            title.FontWeight = FontWeights.SemiBold;
            title.TextTrimming = TextTrimming.CharacterEllipsis;
            title.ToolTip = name;
            var path = UI.Hint(detail);
            path.TextWrapping = TextWrapping.NoWrap;
            path.TextTrimming = TextTrimming.CharacterEllipsis;
            path.ToolTip = detail;
            summary.Children.Add(title);
            summary.Children.Add(path);
            row.Children.Add(summary);
            return row;
        }

        private static Button AddRowButton(Panel panel, string label, Action click)
        {
            Button button = UI.Button(label, click);
            button.Padding = new Thickness(9, 7, 9, 7);
            button.Margin = new Thickness(6, 0, 0, 0);
            panel.Children.Add(button);
            return button;
        }

        private void EditRule(ApplicationRule existing)
        {
            ApplicationRule result = Dialogs.EditRule(Window, settings, existing);
            if (result == null) return;
            Commit(delegate
            {
                if (existing == null) settings.Rules.Add(result);
                else settings.Rules[settings.Rules.IndexOf(existing)] = result;
            });
        }

        private void EditProfile(Profile existing)
        {
            Profile result = Dialogs.EditProfile(Window, existing);
            if (result == null) return;
            serversPage = true;
            lastProbe.Remove(result.ID);
            Commit(delegate
            {
                if (existing == null)
                {
                    settings.Profiles.Add(result);
                    if (String.IsNullOrEmpty(settings.DefaultProxy)) settings.DefaultProxy = result.ID;
                }
                else settings.Profiles[settings.Profiles.IndexOf(existing)] = result;
            });
        }

        private void DeleteProfile(Profile profile)
        {
            if (settings.Rules.Select(r => r.Policy).Concat(new[] { settings.Default }).Any(p =>
                p.Action == "proxy" && (String.IsNullOrEmpty(p.ProxyID) ? settings.DefaultProxy : p.ProxyID) == profile.ID))
            {
                ShowError("Этот сервер используется одним из правил. Сначала выберите другой маршрут в соответствующем правиле.");
                return;
            }
            if (!Confirm("Удалить сервер «" + profile.Name + "»?")) return;
            Commit(delegate
            {
                settings.Profiles.Remove(profile);
                if (settings.DefaultProxy == profile.ID) settings.DefaultProxy = settings.Profiles.Select(p => p.ID).FirstOrDefault();
            });
        }

        private async Task TestProfileAsync(Profile profile)
        {
            if (!probing.Add(profile.ID)) return;
            lastProbe.Remove(profile.ID);
            Refresh();
            try
            {
                var response = await CoreClient.RequestAsync("test", "tested",
                    new Settings { Profiles = new List<Profile> { profile }, TestProxy = profile.ID });
                if (settings.FindProfile(profile.ID) == profile)
                    lastProbe[profile.ID] = "Доступен · " + response["Milliseconds"] + " мс · IP " + response["IP"];
            }
            catch (Exception error)
            {
                if (settings.FindProfile(profile.ID) == profile)
                {
                    lastProbe[profile.ID] = "Проверка не прошла";
                    Log(error.Message);
                    ShowError(error.Message);
                }
            }
            finally { probing.Remove(profile.ID); if (Window.IsVisible) Refresh(); }
        }

        private void Commit(Action mutation, bool rebuild = true)
        {
            var before = new JavaScriptSerializer().Deserialize<Settings>(SettingsStore.Serialize(settings));
            try
            {
                mutation();
                SettingsStore.Save(settings);
                revision++;
                if (core != null || busy) pendingChanges = true;
                fault = null;
            }
            catch (Exception error)
            {
                settings = before;
                ShowError("Не удалось сохранить настройки. " + error.Message);
                rebuild = true;
            }
            if (rebuild) Refresh();
            else RefreshStatus();
        }

        private string ConfigurationIssue()
        {
            if (settings.Rules.Count == 0 && settings.Default.Action == "direct")
                return settings.Profiles.Count == 0 ? "Добавьте сервер и выберите приложение." : "Добавьте правило или измените маршрут для остальных приложений.";
            foreach (Policy policy in settings.Rules.Select(rule => rule.Policy).Concat(new[] { settings.Default }))
                if (policy.Action == "proxy" && settings.FindProfile(String.IsNullOrEmpty(policy.ProxyID) ? settings.DefaultProxy : policy.ProxyID) == null)
                    return "Добавьте или выберите сервер для всех правил с прокси.";
            return null;
        }

        private void RefreshStatus()
        {
            bool running = core != null && !busy;
            string issue = ConfigurationIssue();
            string detail = pendingChanges ? "Настройки сохранены. Примените их для новых подключений." :
                "Правила действуют для новых TCP- и UDP-соединений.";
            if (!tunnelIPv6) detail = "Режим IPv4. " + detail;
            statusTitle.Text = busy ? "Настраиваем туннель…" : running ? "Туннель включён" :
                restore != null ? "Восстанавливаем туннель…" : fault != null ? "Туннель остановлен" : "Туннель выключен";
            statusDetail.Text = busy ? "Настраиваем и проверяем маршруты Windows." : running ? detail :
                restore != null ? fault ?? "Повторяем подключение автоматически." : fault ?? issue ?? "Настройки готовы к подключению.";
            statusDot.Fill = UI.Brush(busy ? "#F7CF89" : running ? "#B9F59E" : fault != null ? "#FFB2A9" : "#8197AD");
            string action = running ? "Отключить" : restore != null ? "Отменить восстановление" : "Подключить";
            connect.Content = action;
            connect.Style = running ? (Style)Application.Current.FindResource(typeof(Button)) : UI.Resource<Style>("Primary");
            connect.IsEnabled = !busy && !quitting && (running || restore != null || issue == null);
            apply.Visibility = running && pendingChanges ? Visibility.Visible : Visibility.Collapsed;
            apply.IsEnabled = !quitting && issue == null;
            if (tray != null) tray.Update(running, statusTitle.Text, action, connect.IsEnabled);
        }

        private async Task ToggleConnectionAsync()
        {
            if (busy || quitting) return;
            if (core != null || restore != null)
            {
                if (restore != null) restore.Cancel();
                RememberTunnel(false);
                LogTunnel(core == null ? "Восстановление отменено вручную." : "Туннель отключён вручную.");
                await StopAsync();
            }
            else await ConnectAsync(false);
        }

        public async Task RestoreAsync(int firstDelay = 0)
        {
            if (restore != null || core != null || quitting) return;
            if (!settings.ResumeTunnel)
            {
                LogTunnel("В настройках сохранено выключенное состояние туннеля.");
                return;
            }
            var attempt = new CancellationTokenSource();
            restore = attempt;
            int[] retryDelays = { 3, 8, 15, 30, 60 };
            int delay = firstDelay;
            int failures = 0;
            LogTunnel("Начато автоматическое восстановление туннеля.");
            RefreshStatus();
            try
            {
                while (!quitting && settings.ResumeTunnel)
                {
                    string issue = ConfigurationIssue();
                    if (issue != null)
                    {
                        fault = issue;
                        LogTunnel("Автоматическое восстановление остановлено. " + issue);
                        if (tray != null) tray.ReportStartupFailure(false);
                        return;
                    }
                    await Task.Delay(TimeSpan.FromSeconds(delay), attempt.Token);
                    if (quitting || attempt.IsCancellationRequested || core != null) return;
                    if (await ConnectAsync(true) && core != null)
                    {
                        LogTunnel("Туннель восстановлен.");
                        return;
                    }
                    if (quitting || attempt.IsCancellationRequested) return;
                    if (++failures == 4 && tray != null) tray.ReportStartupFailure(true);
                    delay = retryDelays[Math.Min(failures - 1, retryDelays.Length - 1)];
                }
            }
            catch (OperationCanceledException) { }
            finally
            {
                restore = null;
                attempt.Dispose();
                RefreshStatus();
            }
        }

        private async Task<bool> ConnectAsync(bool automatic)
        {
            if (busy || quitting || core != null || ConfigurationIssue() != null) return false;
            transition = new TaskCompletionSource<bool>();
            fault = null;
            RefreshStatus();
            int startingRevision = revision;
            var client = new CoreClient("run", "ready", Log);
            starting = client;
            try
            {
                Exception failure = null;
                Dictionary<string, object> ready = null;
                try { ready = await client.StartAsync(settings, true, 25000); }
                catch (Exception error) { failure = error; }
                if (failure == null)
                {
                    object ipv6;
                    tunnelIPv6 = ready == null || !ready.TryGetValue("IPv6", out ipv6) || Convert.ToBoolean(ipv6);
                    core = client;
                    pendingChanges = startingRevision != revision;
                    ObserveCore(client);
                    if (!quitting && core != null) RememberTunnel(true);
                    if (!automatic && core != null) LogTunnel("Туннель подключён вручную.");
                    return core != null;
                }
                try { await client.StopAsync(); }
                catch (Exception stopError) { Log(stopError.Message); }
                finally { client.Dispose(); }
                fault = "Подключить туннель не удалось. См. диагностику.";
                LogTunnel("Подключить туннель не удалось. " + failure.Message);
                if (!automatic && !quitting) ShowError(failure.Message);
                return false;
            }
            finally
            {
                starting = null;
                EndTransition();
            }
        }

        private async void ObserveCore(CoreClient observed)
        {
            await observed.Exited;
            if (core != observed) return;
            core = null;
            observed.Dispose();
            pendingChanges = false;
            fault = "Движок завершился. Подробности в диагностике.";
            LogTunnel(fault);
            RefreshStatus();
            if (!quitting && restore == null && settings.ResumeTunnel)
                await RestoreAsync(10);
        }

        private async Task StopAsync()
        {
            if (busy || core == null) return;
            transition = new TaskCompletionSource<bool>();
            RefreshStatus();
            var client = core;
            core = null;
            try
            {
                await client.StopAsync();
                pendingChanges = false;
                fault = null;
            }
            catch (Exception error)
            {
                fault = "Windows сообщила об ошибке при отключении.";
                Log(error.Message);
                if (!quitting) ShowError(error.Message);
            }
            finally
            {
                client.Dispose();
                EndTransition();
            }
        }

        private void EndTransition()
        {
            var completed = transition;
            transition = null;
            RefreshStatus();
            completed.TrySetResult(true);
        }

        private void RememberTunnel(bool enabled)
        {
            if (settings.ResumeTunnel == enabled) return;
            settings.ResumeTunnel = enabled;
            try
            {
                SettingsStore.Save(settings);
            }
            catch (Exception error)
            {
                settings.ResumeTunnel = !enabled;
                Log(error.Message);
                if (!quitting) ShowError("Не удалось запомнить состояние туннеля. " + error.Message);
            }
        }

        private async Task RestartAsync()
        {
            if (busy || quitting || ConfigurationIssue() != null) return;
            await StopAsync();
            if (!quitting && String.IsNullOrEmpty(fault)) await ConnectAsync(false);
        }

        private bool Confirm(string message)
        {
            return MessageBox.Show(Window, message, "ProxyRey", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
        }

        private void ShowError(string message)
        {
            if (!Window.IsVisible) Reveal();
            MessageBox.Show(Window, message, "ProxyRey", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        private void Log(string message)
        {
            lock (logs)
            {
                logs.Add(DiagnosticLine(message));
                if (logs.Count > 120) logs.RemoveAt(0);
            }
        }

        private void LogTunnel(string message)
        {
            tunnelLog.Add(DiagnosticLine(message));
            if (tunnelLog.Count > 40) tunnelLog.RemoveAt(0);
        }

        private static string DiagnosticLine(string message)
        {
            return DateTime.Now.ToString("HH:mm:ss") + "  " + terminalFormatting.Replace(message, "");
        }

        private void ShowDiagnostics()
        {
            var root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            var hint = UI.Hint("Подключения и сообщения движка за текущий запуск.");
            hint.Margin = new Thickness(0, 0, 0, 10);
            root.Children.Add(hint);
            string text;
            lock (logs)
            {
                text = String.Join(Environment.NewLine, tunnelLog);
                if (logs.Count > 0) text += (text.Length == 0 ? "" : Environment.NewLine + Environment.NewLine) +
                    "Сообщения движка" + Environment.NewLine + String.Join(Environment.NewLine, logs);
            }
            if (text.Length == 0) text = "Пока нет событий.";
            var output = new TextBox { Text = text, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalContentAlignment = VerticalAlignment.Top };
            Grid.SetRow(output, 1);
            root.Children.Add(output);
            UI.Dialog(Window, "Диагностика", root, 720, 440).ShowDialog();
        }

        private void ShowPreferences()
        {
            var panel = new StackPanel();
            var root = new Grid();
            root.Children.Add(panel);
            panel.Children.Add(UI.Text("Запуск Windows", "Section"));
            var autostart = new CheckBox
            {
                Content = "Запускать ProxyRey при входе в Windows",
                Margin = new Thickness(0, 13, 0, 0),
                IsEnabled = WindowsStartup.Installed
            };
            panel.Children.Add(autostart);
            panel.Children.Add(UI.Hint(WindowsStartup.Installed
                ? "ProxyRey откроется в трее и восстановит туннель, если проксирование было включено."
                : "Установите ProxyRey, чтобы включить автозапуск."));
            var feedback = UI.Error();
            panel.Children.Add(feedback);
            try { autostart.IsChecked = WindowsStartup.IsEnabled(); }
            catch (Exception error) { feedback.Text = "Не удалось прочитать состояние автозапуска. " + error.Message; }
            bool updating = false;
            autostart.Click += delegate
            {
                if (updating) return;
                bool enabled = autostart.IsChecked == true;
                try
                {
                    WindowsStartup.SetEnabled(enabled, WindowsStartup.CurrentUserSid);
                    feedback.Text = "";
                }
                catch (Exception error)
                {
                    updating = true;
                    autostart.IsChecked = !enabled;
                    updating = false;
                    feedback.Text = "Не удалось изменить автозапуск. " + error.Message;
                }
            };
            UI.Dialog(Window, "Параметры", root, 535).ShowDialog();
        }

        private void OnClosing(object sender, CancelEventArgs args)
        {
            if (quitting) return;
            args.Cancel = true;
            Window.Dispatcher.BeginInvoke(new Action(Window.Hide));
        }

        private async Task QuitAsync()
        {
            if (quitting) return;
            quitting = true;
            if (restore != null) restore.Cancel();
            RefreshStatus();
            if (starting != null) starting.RequestStop();
            if (transition != null) await transition.Task;
            await StopAsync();
            Application.Current.Shutdown();
        }

        public void PrepareForShutdown()
        {
            quitting = true;
            if (restore != null) restore.Cancel();
            if (starting != null) starting.RequestStop();
            if (core != null) core.RequestStop();
        }

        public void Dispose()
        {
            PrepareForShutdown();
            var disposingTray = tray;
            tray = null;
            if (disposingTray != null) disposingTray.Dispose();
        }
    }
}
