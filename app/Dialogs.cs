using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Microsoft.Win32;

namespace ProxyRey
{
    internal static class Dialogs
    {
        private static Grid GridWithRows(params GridLength[] heights)
        {
            var grid = new Grid();
            foreach (GridLength height in heights) grid.RowDefinitions.Add(new RowDefinition { Height = height });
            return grid;
        }

        public static Profile EditProfile(Window owner, Profile existing)
        {
            var root = GridWithRows(GridLength.Auto, GridLength.Auto);
            string title = existing == null ? "Новый сервер" : "Редактировать сервер";
            Window dialog = UI.Dialog(owner, title, root, 535);
            var form = new StackPanel();
            root.Children.Add(form);
            form.Children.Add(UI.Text(title, "Section"));
            string imported = existing == null ? "" : existing.Link;
            var tabs = new ComboBox
            {
                ItemsSource = new[] { new Choice("manual", "Адрес и порт"), new Choice("link", "Ссылка подключения") },
                DisplayMemberPath = "Label", SelectedValuePath = "Key", SelectedValue = String.IsNullOrEmpty(imported) ? "manual" : "link"
            };
            UI.Field(form, "Способ добавления", tabs);
            var name = new TextBox { Text = existing == null ? "" : existing.Name, MaxLength = 100 };
            UI.Field(form, "Название", name);
            var manualPanel = new StackPanel();
            var linkPanel = new StackPanel();
            form.Children.Add(manualPanel);
            form.Children.Add(linkPanel);
            var types = new ComboBox
            {
                ItemsSource = new[] { new Choice("socks5", "SOCKS5"), new Choice("http", "HTTP"), new Choice("https", "HTTPS") },
                DisplayMemberPath = "Label", SelectedValuePath = "Key",
                SelectedValue = existing != null && String.IsNullOrEmpty(imported) ? existing.Type : "socks5"
            };
            UI.Field(manualPanel, "Протокол", types);
            var host = new TextBox { Text = existing == null || !String.IsNullOrEmpty(imported) ? "" : existing.Host, MaxLength = 255 };
            var port = new TextBox { Text = existing == null || !String.IsNullOrEmpty(imported) ? "1080" : existing.Port.ToString(), MaxLength = 5 };
            var pair = new Grid();
            pair.ColumnDefinitions.Add(new ColumnDefinition());
            pair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            var hosts = new StackPanel { Margin = new Thickness(0, 0, 10, 0) };
            var ports = new StackPanel();
            UI.Field(hosts, "Хост или IP", host);
            UI.Field(ports, "Порт", port);
            pair.Children.Add(hosts);
            Grid.SetColumn(ports, 1);
            pair.Children.Add(ports);
            manualPanel.Children.Add(pair);
            var user = new TextBox { Text = existing == null ? "" : existing.Username, MaxLength = 255 };
            var password = new PasswordBox { Password = existing == null ? "" : existing.Password ?? "", MaxLength = 255 };
            UI.Field(manualPanel, "Имя пользователя (если требуется)", user);
            UI.Field(manualPanel, "Пароль (если требуется)", password);
            var link = new PasswordBox { Password = imported ?? "", MaxLength = 8192 };
            UI.Field(linkPanel, "Ссылка", link);
            linkPanel.Children.Add(UI.Hint("SOCKS5, HTTP(S), VLESS, Trojan и Shadowsocks"));
            var paste = UI.Button("Вставить из буфера", delegate
            {
                try { if (Clipboard.ContainsText()) link.Password = Clipboard.GetText().Trim(); }
                catch (System.Runtime.InteropServices.COMException) { }
            });
            paste.HorizontalAlignment = HorizontalAlignment.Left;
            paste.Margin = new Thickness(0, 9, 0, 0);
            linkPanel.Children.Add(paste);
            Action showSelected = delegate
            {
                bool byLink = (string)tabs.SelectedValue == "link";
                manualPanel.Visibility = byLink ? Visibility.Collapsed : Visibility.Visible;
                linkPanel.Visibility = byLink ? Visibility.Visible : Visibility.Collapsed;
            };
            tabs.SelectionChanged += delegate { showSelected(); };
            showSelected();
            types.SelectionChanged += delegate
            {
                if (port.Text == "" || port.Text == "1080" || port.Text == "8080" || port.Text == "8443")
                    port.Text = (string)types.SelectedValue == "http" ? "8080" : (string)types.SelectedValue == "https" ? "8443" : "1080";
            };
            var error = UI.Error();
            form.Children.Add(error);
            Profile result = null;
            var submit = new Button { Content = "Сохранить сервер", Style = UI.Resource<Style>("Primary") };
            submit.Click += async delegate
            {
                error.Text = "";
                bool byLink = (string)tabs.SelectedValue == "link";
                int portNumber = 0;
                if (!byLink && (!Int32.TryParse(port.Text.Trim(), out portNumber) || portNumber < 1 || portNumber > 65535))
                {
                    error.Text = "Введите порт от 1 до 65535.";
                    return;
                }
                if (byLink && String.IsNullOrWhiteSpace(link.Password))
                {
                    error.Text = "Вставьте ссылку на сервер.";
                    return;
                }
                string address = host.Text.Trim().Trim('[', ']');
                if (!byLink && Uri.CheckHostName(address) == UriHostNameType.Dns)
                {
                    try { address = new System.Globalization.IdnMapping().GetAscii(address); }
                    catch (ArgumentException) { error.Text = "Проверьте адрес сервера."; return; }
                }
                var candidate = new Profile
                {
                    ID = existing == null ? Guid.NewGuid().ToString("N") : existing.ID,
                    Name = name.Text.Trim(), Type = byLink ? "" : (string)types.SelectedValue,
                    Host = byLink ? "" : address, Port = portNumber,
                    Username = byLink ? "" : user.Text, Password = byLink ? "" : password.Password,
                    Link = byLink ? link.Password.Trim() : ""
                };
                submit.IsEnabled = false;
                try
                {
                    var fields = await CoreClient.RequestAsync("inspect", "profile",
                        new Settings { Profiles = new List<Profile> { candidate }, TestProxy = candidate.ID });
                    if (byLink)
                    {
                        candidate.Host = Convert.ToString(fields["Host"]);
                        candidate.Port = Convert.ToInt32(fields["Port"]);
                        string kind = Convert.ToString(fields["Type"]);
                        Uri parsed;
                        if (Uri.TryCreate(candidate.Link, UriKind.Absolute, out parsed) && parsed.Scheme == "https") kind = "https";
                        candidate.Type = kind == "socks" ? "socks5" : kind;
                        if (String.IsNullOrEmpty(candidate.Name) && Uri.TryCreate(candidate.Link, UriKind.Absolute, out parsed)
                            && !String.IsNullOrEmpty(parsed.Fragment))
                            candidate.Name = Uri.UnescapeDataString(parsed.Fragment.Substring(1));
                    }
                    if (String.IsNullOrWhiteSpace(candidate.Name)) candidate.Name = candidate.Host;
                    result = candidate;
                    if (dialog.IsVisible) dialog.DialogResult = true;
                }
                catch (Exception failure) { error.Text = failure.Message; }
                finally { submit.IsEnabled = true; }
            };
            UI.Buttons(root, 1, submit, dialog);
            return dialog.ShowDialog() == true ? result : null;
        }

        public static ApplicationRule EditRule(Window owner, Settings settings, ApplicationRule existing)
        {
            bool choose = existing == null;
            string title = choose ? "Выбрать приложение" : "Редактировать правило";
            var root = GridWithRows(GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto);
            Window dialog = UI.Dialog(owner, title, root, choose ? 665 : 540, choose ? 670 : 0);
            var heading = new StackPanel();
            root.Children.Add(heading);
            heading.Children.Add(UI.Text(choose ? title : existing.Name, "Section"));
            if (!choose) heading.Children.Add(UI.Hint(existing.Path));
            AppEntry selected = null;
            var error = UI.Error();
            var configured = AppCatalog.ConfiguredPaths(settings.Rules);
            const string duplicate = "У приложения уже есть правило. Его можно изменить в основном списке.";
            if (choose)
            {
                var search = new TextBox();
                UI.Field(heading, "Поиск по названию или файлу", search);
                var catalog = new ListBox { Margin = new Thickness(0, 8, 0, 3) };
                catalog.SetValue(ScrollViewer.HorizontalScrollBarVisibilityProperty, ScrollBarVisibility.Disabled);
                var item = new FrameworkElementFactory(typeof(StackPanel));
                var label = new FrameworkElementFactory(typeof(TextBlock));
                label.SetBinding(TextBlock.TextProperty, new Binding("Name"));
                label.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
                item.AppendChild(label);
                var details = new FrameworkElementFactory(typeof(TextBlock));
                details.SetBinding(TextBlock.TextProperty, new Binding("Detail"));
                details.SetValue(TextBlock.ForegroundProperty, UI.Resource<System.Windows.Media.Brush>("Muted"));
                details.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
                details.SetValue(TextBlock.FontSizeProperty, 11.0);
                item.AppendChild(details);
                catalog.ItemTemplate = new DataTemplate { VisualTree = item };
                Grid.SetRow(catalog, 1);
                root.Children.Add(catalog);
                var available = new List<AppEntry>();
                Action filter = delegate
                {
                    AppEntry previous = selected;
                    string query = search.Text.Trim();
                    catalog.ItemsSource = available.Where(a => a.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                        a.Path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                    if (previous != null) catalog.SelectedItem = previous;
                };
                search.TextChanged += delegate { filter(); };
                catalog.SelectionChanged += delegate { selected = catalog.SelectedItem as AppEntry; };
                var listStatus = UI.Hint("Ищем запущенные приложения и ярлыки меню «Пуск»…");
                var options = new DockPanel();
                Grid.SetRow(options, 2);
                root.Children.Add(options);
                var browse = UI.Button("Обзор .exe…", delegate
                {
                    var picker = new OpenFileDialog { Filter = "Приложения (*.exe)|*.exe", CheckFileExists = true, DereferenceLinks = true };
                    if (picker.ShowDialog(dialog) != true) return;
                    string path = picker.FileName;
                    if (configured(path)) { error.Text = duplicate; return; }
                    error.Text = "";
                    AppEntry entry = available.FirstOrDefault(a => String.Equals(a.Path, path, StringComparison.OrdinalIgnoreCase));
                    if (entry == null)
                    {
                        entry = new AppEntry { Name = Path.GetFileNameWithoutExtension(path), Path = path, Detail = path };
                        available.Insert(0, entry);
                    }
                    search.Clear();
                    filter();
                    catalog.SelectedItem = entry;
                    catalog.ScrollIntoView(entry);
                });
                DockPanel.SetDock(browse, Dock.Right);
                options.Children.Add(browse);
                options.Children.Add(listStatus);
                dialog.Loaded += async delegate
                {
                    search.Focus();
                    try
                    {
                        var entries = await Task.Run((Func<List<AppEntry>>)AppCatalog.Load);
                        foreach (var entry in entries)
                            if (!configured(entry.Path) && !available.Any(a => String.Equals(a.Path, entry.Path, StringComparison.OrdinalIgnoreCase))) available.Add(entry);
                        filter();
                        listStatus.Text = "Можно выбрать запущенную программу или найти файл .exe.";
                    }
                    catch (Exception) { listStatus.Text = "Список недоступен. Выберите файл через «Обзор .exe…»."; }
                };
            }
            var form = new StackPanel();
            Grid.SetRow(form, 3);
            root.Children.Add(form);
            var initial = choose ? new Policy { Action = settings.FindProfile(settings.DefaultProxy) == null ? "direct" : "proxy" } : existing.Policy;
            var policy = new PolicyFields(form, settings, initial);
            var children = new CheckBox
            {
                Content = "Применять правило к дочерним процессам", IsChecked = !choose && existing.Children,
                Margin = new Thickness(0, 13, 0, 0)
            };
            form.Children.Add(children);
            form.Children.Add(UI.Hint("Например, к curl, PowerShell и другим программам, которые запускает это приложение."));
            form.Children.Add(error);
            ApplicationRule result = null;
            var submit = UI.Button(choose ? "Добавить правило" : "Сохранить правило", delegate
            {
                if (choose && selected == null) { error.Text = "Выберите приложение из списка."; return; }
                string path = choose ? selected.Path : existing.Path;
                if (choose && configured(path))
                {
                    error.Text = duplicate;
                    return;
                }
                if (!policy.HasServer) { error.Text = "Добавьте сервер в разделе «Серверы»."; return; }
                result = new ApplicationRule { Path = path, Name = choose ? selected.Name : existing.Name, Policy = policy.Value, Children = children.IsChecked == true };
                dialog.DialogResult = true;
            }, true);
            var footer = GridWithRows(GridLength.Auto);
            form.Children.Add(footer);
            UI.Buttons(footer, 0, submit, dialog);
            return dialog.ShowDialog() == true ? result : null;
        }
    }
}
