using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Markup;

namespace ProxyRey
{
    internal static class UI
    {
        public static T Resource<T>(string name) { return (T)Application.Current.FindResource(name); }

        public static T Xaml<T>(string name)
        {
            using (Stream stream = typeof(UI).Assembly.GetManifestResourceStream(name))
                return (T)XamlReader.Load(stream);
        }

        public static TextBlock Text(string text, string style = null, double size = 0)
        {
            var block = new TextBlock { Text = text };
            if (style != null) block.Style = Resource<Style>(style);
            if (size > 0) block.FontSize = size;
            return block;
        }

        public static TextBlock Hint(string text)
        {
            var block = Text(text, "MutedText", 13);
            block.Margin = new Thickness(0, 4, 0, 0);
            return block;
        }

        public static Button Button(string label, Action click, bool primary = false)
        {
            var button = new Button { Content = label };
            if (primary) button.Style = Resource<Style>("Primary");
            button.Click += delegate { click(); };
            return button;
        }

        public static Border Card(UIElement content, double bottom = 9)
        {
            return new Border { Child = content, Style = Resource<Style>("Card"), Margin = new Thickness(0, 0, 0, bottom) };
        }

        public static Border Badge(string text, string action)
        {
            var label = Text(text, null, 12);
            label.TextTrimming = TextTrimming.CharacterEllipsis;
            label.MaxWidth = 160;
            var badge = new Border
            {
                Child = label, CornerRadius = new CornerRadius(5), ToolTip = text,
                Padding = new Thickness(8, 4, 8, 4), VerticalAlignment = VerticalAlignment.Center
            };
            switch (action)
            {
                case "proxy":
                    label.Foreground = Resource<Brush>("Accent");
                    badge.Background = Brush("#243D35");
                    break;
                case "block":
                    label.Foreground = Resource<Brush>("Danger");
                    badge.Background = Brush("#3A2D33");
                    break;
                default:
                    label.Foreground = Resource<Brush>("Muted");
                    badge.Background = Brush("#243344");
                    break;
            }
            return badge;
        }

        public static Brush Brush(string hex)
        {
            return (Brush)new BrushConverter().ConvertFromInvariantString(hex);
        }

        public static void Field(Panel panel, string label, FrameworkElement control)
        {
            var caption = new Label
            {
                Content = label, Target = control, Foreground = Resource<Brush>("Text"),
                FontWeight = FontWeights.SemiBold, Padding = new Thickness(0),
                Margin = new Thickness(0, 10, 0, 5)
            };
            panel.Children.Add(caption);
            panel.Children.Add(control);
        }

        public static Window Dialog(Window owner, string title, Grid root, double width, double height = 0)
        {
            var dialog = new Window
            {
                Owner = owner, Title = title + " — ProxyRey", Width = width,
                ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false, Content = root,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            };
            if (height == 0) dialog.SizeToContent = SizeToContent.Height;
            else dialog.Height = height;
            root.Margin = new Thickness(23);
            return dialog;
        }

        public static TextBlock Error()
        {
            return new TextBlock { Foreground = Resource<Brush>("Danger"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 9, 0, 0) };
        }

        public static StackPanel Buttons(Grid root, int row, Button action, Window window)
        {
            var bar = new StackPanel
            {
                Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 15, 0, 0)
            };
            var cancel = new Button { Content = "Отмена", IsCancel = true, Margin = new Thickness(0, 0, 8, 0) };
            action.IsDefault = true;
            bar.Children.Add(cancel);
            bar.Children.Add(action);
            Grid.SetRow(bar, row);
            root.Children.Add(bar);
            return bar;
        }
    }

    internal sealed class Choice
    {
        public string Key { get; private set; }
        public string Label { get; private set; }
        public Choice(string key, string label) { Key = key; Label = label; }
    }

    internal sealed class PolicyFields
    {
        private readonly ComboBox action;
        private readonly ComboBox profile;
        private readonly StackPanel serverPane;
        private readonly Settings settings;
        public event Action Changed;

        public PolicyFields(StackPanel container, Settings settings, Policy current, bool inline = false)
        {
            this.settings = settings;
            action = new ComboBox
            {
                ItemsSource = new[] { new Choice("direct", "Напрямую"), new Choice("proxy", "Через прокси"), new Choice("block", "Блокировать") },
                DisplayMemberPath = "Label", SelectedValuePath = "Key", SelectedValue = current.Action, MinWidth = 140
            };
            var main = settings.FindProfile(settings.DefaultProxy);
            var profiles = new List<Choice>
            {
                new Choice("", main == null ? "Основной сервер" : "Основной · " + main.Name)
            };
            profiles.AddRange(settings.Profiles.Select(p => new Choice(p.ID, p.Name)));
            profile = new ComboBox
            {
                ItemsSource = profiles, DisplayMemberPath = "Label", SelectedValuePath = "Key",
                SelectedValue = current.ProxyID ?? "", MinWidth = 160, MaxWidth = inline ? 230 : Double.PositiveInfinity
            };
            serverPane = new StackPanel();
            if (inline)
            {
                serverPane.Margin = new Thickness(8, 0, 0, 0);
                container.Children.Add(action);
                serverPane.Children.Add(profile);
            }
            else
            {
                UI.Field(container, "Подключение", action);
                UI.Field(serverPane, "Сервер", profile);
            }
            container.Children.Add(serverPane);
            UpdateVisibility();
            action.SelectionChanged += delegate { UpdateVisibility(); Notify(); };
            profile.SelectionChanged += delegate { Notify(); };
        }

        public Policy Value
        {
            get
            {
                string key = (string)action.SelectedValue;
                return new Policy { Action = key ?? "direct", ProxyID = key == "proxy" ? (string)profile.SelectedValue : "" };
            }
        }

        public bool HasServer
        {
            get
            {
                Policy value = Value;
                return value.Action != "proxy" || settings.FindProfile(String.IsNullOrEmpty(value.ProxyID) ? settings.DefaultProxy : value.ProxyID) != null;
            }
        }

        private void UpdateVisibility() { serverPane.Visibility = Value.Action == "proxy" ? Visibility.Visible : Visibility.Collapsed; }

        private void Notify()
        {
            Action handler = Changed;
            if (handler != null) handler();
        }
    }
}
