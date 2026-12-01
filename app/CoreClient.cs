using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace ProxyRey
{
    internal sealed class CoreClient : IDisposable
    {
        private const string Prefix = "@proxyrey:";
        private readonly Process process;
        private readonly TaskCompletionSource<bool> exited = new TaskCompletionSource<bool>();
        private readonly TaskCompletionSource<Dictionary<string, object>> message = new TaskCompletionSource<Dictionary<string, object>>();
        private readonly Queue<string> lines = new Queue<string>();
        private bool started;
        private bool disposed;
        public event Action<string> Diagnostic;
        public Task Exited { get { return exited.Task; } }

        public CoreClient(string mode, string expected, Action<string> diagnostics = null)
        {
            string folder = AppDomain.CurrentDomain.BaseDirectory;
            process = new Process();
            if (diagnostics != null) Diagnostic += diagnostics;
            process.StartInfo = new ProcessStartInfo(Path.Combine(folder, "ProxyRey.Core.exe"), mode)
            {
                WorkingDirectory = folder,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs args)
            {
                string text = args.Data;
                string marker = Prefix + expected + " ";
                if (text == null) return;
                if (!text.StartsWith(marker, StringComparison.Ordinal))
                {
                    Log(text);
                    return;
                }
                try
                {
                    message.TrySetResult(new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text.Substring(marker.Length)));
                }
                catch (ArgumentException error) { message.TrySetException(error); }
            };
            process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs args) { if (args.Data != null) Log(args.Data); };
        }

        private void Log(string text)
        {
            lock (lines)
            {
                lines.Enqueue(text);
                if (lines.Count > 10) lines.Dequeue();
            }
            Action<string> handler = Diagnostic;
            if (handler != null) handler(text);
        }

        public async Task<Dictionary<string, object>> StartAsync(Settings settings, bool keepInput, int timeoutMilliseconds)
        {
            process.Start();
            started = true;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            ThreadPool.QueueUserWorkItem(delegate { ObserveExit(); });
            byte[] payload = Encoding.UTF8.GetBytes(SettingsStore.Serialize(settings) + "\n");
            await process.StandardInput.BaseStream.WriteAsync(payload, 0, payload.Length);
            await process.StandardInput.BaseStream.FlushAsync();
            if (!keepInput) process.StandardInput.Close();
            Task result = await Task.WhenAny(message.Task, Task.Delay(timeoutMilliseconds));
            if (result != message.Task) throw new TimeoutException("Движок не ответил вовремя.");
            return await message.Task;
        }

        private void ObserveExit()
        {
            int exitCode;
            try { process.WaitForExit(); exitCode = process.ExitCode; }
            catch (InvalidOperationException) { exitCode = -1; }
            string error;
            lock (lines) error = String.Join(Environment.NewLine, lines.ToArray());
            if (String.IsNullOrWhiteSpace(error)) error = "Движок завершился до ответа. Код " + exitCode + ".";
            message.TrySetException(new InvalidOperationException(error));
            exited.TrySetResult(true);
        }

        public void RequestStop()
        {
            if (!started) return;
            try { process.StandardInput.Close(); }
            catch (IOException) { }
            catch (InvalidOperationException) { }
        }

        public async Task StopAsync()
        {
            if (!started) return;
            RequestStop();
            if (await Task.WhenAny(Exited, Task.Delay(5000)) != Exited)
            {
                Kill();
                if (await Task.WhenAny(Exited, Task.Delay(2000)) != Exited)
                    throw new TimeoutException("Windows не завершила процесс туннеля.");
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            if (!Exited.IsCompleted) Kill();
            process.Dispose();
        }

        private void Kill()
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
        }

        public static async Task<Dictionary<string, object>> RequestAsync(string mode, string expected, Settings settings)
        {
            using (var client = new CoreClient(mode, expected))
            {
                ExceptionDispatchInfo failure = null;
                Dictionary<string, object> response = null;
                try { response = await client.StartAsync(settings, false, 16000); }
                catch (Exception error) { failure = ExceptionDispatchInfo.Capture(error); }
                try { await client.StopAsync(); }
                catch (Exception) { if (failure == null) throw; }
                if (failure != null) failure.Throw();
                return response;
            }
        }
    }
}
