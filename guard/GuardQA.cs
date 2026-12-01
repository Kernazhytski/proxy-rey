using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using ProxyRey;

internal static class GuardQA
{
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
    [DllImport("GuardQA.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint PrQaSetup(string path, bool remove);
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
    [DllImport("GuardQA.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint PrQaTree(ref Guid key, string onlyExe, byte[] policy, uint size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
    [DllImport("GuardQA.dll", ExactSpelling = true)]
    private static extern uint PrOpenLease(uint index, out IntPtr lease);
    [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
    [DllImport("iphlpapi.dll")] private static extern uint GetBestInterface(uint address, out uint index);
    private static readonly string Folder = AppDomain.CurrentDomain.BaseDirectory;
    private static readonly string Protected = Path.Combine(Folder, "Protected.exe");
    private static readonly string Control = Path.Combine(Folder, "Control.exe");
    private static readonly string Ticket = Path.Combine(Folder, "armed.utc");
    private static StreamWriter log;
    private static bool ipv6;

    private static void Check(uint code)
    {
        if (code != 0) throw new Exception("WFP returned 0x" + code.ToString("X8"));
    }

    private static Process Start(string file, string args)
    {
        return Process.Start(new ProcessStartInfo(file, args) {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Folder,
            RedirectStandardOutput = true
        });
    }

    private static int Probe(string[] args)
    {
        var address = IPAddress.Parse(args[1]);
        bool tcp = args[2] == "tcp";
        try {
            using (var socket = new Socket(address.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                                           tcp ? ProtocolType.Tcp : ProtocolType.Udp)) {
                socket.SendTimeout = socket.ReceiveTimeout = 1500;
                socket.Connect(new IPEndPoint(address, Int32.Parse(args[3])));
                socket.Send(new byte[] { 79 });
                byte[] reply = new byte[1];
                try { return socket.Receive(reply) == 1 && reply[0] == 80 ? 0 : 2; }
                catch (SocketException e) {
                    if (tcp || e.SocketErrorCode != SocketError.TimedOut) throw;
                    Console.WriteLine("no UDP reply");
                    return 14;
                }
            }
        } catch (SocketException e) {
            Console.WriteLine(e.SocketErrorCode);
            return e.SocketErrorCode == SocketError.AccessDenied ? 13 : 3;
        }
    }

    private static void Exchange(string phase, string exe, bool shouldPass, IPAddress ip, bool tcp)
    {
        bool received = false;
        using (var server = new Socket(ip.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                                       tcp ? ProtocolType.Tcp : ProtocolType.Udp)) {
            server.Bind(new IPEndPoint(ip, 0));
            if (tcp) server.Listen(1);
            int port = ((IPEndPoint)server.LocalEndPoint).Port;
            using (var client = Start(exe, "probe " + ip + (tcp ? " tcp " : " udp ") + port)) {
                try {
                    var timer = Stopwatch.StartNew();
                    while (timer.ElapsedMilliseconds < 4500 && !client.HasExited) {
                        if (!server.Poll(50000, SelectMode.SelectRead)) continue;
                        byte[] packet = new byte[1];
                        if (tcp) {
                            using (var peer = server.Accept()) {
                                peer.ReceiveTimeout = 1500;
                                received = peer.Receive(packet) == 1 && packet[0] == 79;
                                peer.Send(new byte[] { 80 });
                            }
                        } else {
                            EndPoint from = new IPEndPoint(ip, 0);
                            received = server.ReceiveFrom(packet, ref from) == 1 && packet[0] == 79;
                            server.SendTo(new byte[] { 80 }, from);
                        }
                        break;
                    }
                    if (!client.WaitForExit(3500)) throw new TimeoutException("probe timeout");
                    string detail = client.StandardOutput.ReadToEnd().Trim();
                    string line = phase + " " + Path.GetFileName(exe) + " " + ip + " " + (tcp ? "TCP" : "UDP")
                        + " received=" + received + " exit=" + client.ExitCode + " " + detail;
                    log.WriteLine(line);
                    bool denied = client.ExitCode == 13 || (!tcp && client.ExitCode == 14);
                    if (received != shouldPass || (shouldPass ? client.ExitCode != 0 : !denied))
                        throw new Exception("unexpected probe result: " + line);
                } finally { if (!client.HasExited) { client.Kill(); client.WaitForExit(); } }
            }
        }
    }

    private static void Matrix(string phase, bool permit)
    {
        foreach (var ip in ipv6 ? new[] { IPAddress.Loopback, IPAddress.IPv6Loopback } : new[] { IPAddress.Loopback })
            foreach (bool tcp in new[] { true, false }) {
                Exchange(phase, Protected, permit, ip, tcp);
                Exchange(phase, Control, true, ip, tcp);
            }
    }

    private static int InternetProbe()
    {
        try {
            using (var socket = new TcpClient(AddressFamily.InterNetwork)) {
                var pending = socket.BeginConnect(IPAddress.Parse("1.1.1.1"), 443, null, null);
                if (!pending.AsyncWaitHandle.WaitOne(4500)) return 3;
                socket.EndConnect(pending);
                return 0;
            }
        } catch (SocketException e) { return e.SocketErrorCode == SocketError.AccessDenied ? 13 : 3; }
    }

    private static int PublicResult(string exe)
    {
        return ProcessResult(exe, "internet");
    }

    private static int ProcessResult(string exe, string args)
    {
        using (var p = Start(exe, args)) {
            if (!p.WaitForExit(6000)) { p.Kill(); p.WaitForExit(); return 3; }
            return p.ExitCode;
        }
    }

    // Both contexts are narrowed to QA executables. They never match the
    // user's applications, even if an assertion fails or no driver is loaded.
    private static bool Tree(bool enable)
    {
        var root = Path.Combine(Folder, "TreeRoot.exe");
        var leaf = Path.Combine(Folder, "TreeLeaf.exe");
        var settings = new Settings();
        settings.Rules.Add(new ApplicationRule { Path = root, Children = true, Policy = new Policy { Action = "proxy" } });
        var policy = enable ? KillSwitch.Encode(settings) : new byte[0];
        Guid rootKey = new Guid("f7fe2c1f-676e-4ba0-9db1-22c881a24c78");
        Guid leafKey = new Guid("f7fe2c1f-676e-4ba0-9db1-22c881a24c79");
        uint result = PrQaTree(ref rootKey, root, policy, (uint)policy.Length);
        if (enable && result == 1062) {
            log.WriteLine("Tree acceptance pending: kernel callouts are not registered.");
            return false;
        }
        Check(result);
        result = PrQaTree(ref leafKey, leaf, policy, (uint)policy.Length);
        if (enable && result != 0) Check(PrQaTree(ref rootKey, root, new byte[0], 0));
        Check(result);
        return true;
    }

    private static void TreeProbes(string phase)
    {
        var root = Path.Combine(Folder, "TreeRoot.exe");
        var leaf = Path.Combine(Folder, "TreeLeaf.exe");
        int selected = PublicResult(root);
        int child = ProcessResult(root, "spawn-leaf");
        int independent = PublicResult(leaf);
        log.WriteLine(phase + " tree root=" + selected + " child=" + child + " independent=" + independent);
        if (selected != 13 || child != 13 || independent != 0) throw new Exception("kernel process-tree check failed");
    }

    private static void Internet(string phase, bool permit, bool waitForNetwork)
    {
        var timer = Stopwatch.StartNew();
        int control = PublicResult(Control);
        while (waitForNetwork && control != 0 && timer.ElapsedMilliseconds < 60000) {
            Thread.Sleep(1500);
            control = PublicResult(Control);
        }
        int guarded = PublicResult(Protected);
        log.WriteLine(phase + " 1.1.1.1:443 TCP protected=" + guarded + " control=" + control + " (0=connected, 13=AccessDenied)");
        if (control != 0 || guarded != (permit ? 0 : 13)) throw new Exception("public TCP check failed or control offline");
    }

    private static bool IPv6Control()
    {
        try {
            Exchange("ipv6-control", Control, true, IPAddress.IPv6Loopback, true);
            Exchange("ipv6-control", Control, true, IPAddress.IPv6Loopback, false);
            return true;
        } catch (Exception e) {
            log.WriteLine("IPv6 runtime matrix unavailable: " + e.Message);
            return false;
        }
    }

    private static int Main(string[] args)
    {
        try {
            if (args.Length == 4 && args[0] == "probe") return Probe(args);
            if (args.Length != 1) return 2;
            if (args[0] == "internet") return InternetProbe();
            if (args[0] == "spawn-leaf") return PublicResult(Path.Combine(Folder, "TreeLeaf.exe"));
            if (args[0] == "lease") {
                IntPtr handle;
                Check(PrOpenLease((uint)NetworkInterface.LoopbackInterfaceIndex, out handle));
                uint index;
                Check(GetBestInterface(0x01010101u, out index));
                Check(PrOpenLease(index, out handle));
                Console.WriteLine("ready");
                Thread.Sleep(60000);
                return 0;
            }
            if (args[0] == "cleanup") {
                if (File.Exists(Path.Combine(Folder, "tree.armed"))) { Tree(false); File.Delete(Path.Combine(Folder, "tree.armed")); }
                Check(PrQaSetup(Protected, true)); return 0;
            }
            bool boot = args[0] == "boot";
            if (!boot && args[0] != "stage") return 2;
            using (log = new StreamWriter(Path.Combine(Folder, boot ? "boot.log" : "crash.log"), true, Encoding.UTF8)) {
                log.AutoFlush = true;
                try {
                    log.WriteLine(DateTime.UtcNow.ToString("o") + " Windows WFP loopback fixture");
                    if (boot) {
                        if (!File.Exists(Ticket)) return 0;
                        string[] evidence = File.ReadAllLines(Ticket);
                        DateTime armed = DateTime.Parse(evidence[0], null, DateTimeStyles.RoundtripKind);
                        DateTime started = DateTime.UtcNow.AddMilliseconds(-(double)GetTickCount64());
                        log.WriteLine("OS start (UTC, approximate) " + started.ToString("o"));
                        if (started <= armed) throw new Exception("awaiting a new Windows session");
                        try {
                            ipv6 = evidence[1] == "ipv6" || IPv6Control();
                            Matrix("after-startup", false);
                            Internet("after-startup", false, true);
                            if (File.Exists(Path.Combine(Folder, "tree.armed"))) TreeProbes("after-startup");
                            else log.WriteLine("Tree at startup unverified: kernel policy was not armed before shutdown.");
                        }
                        finally {
                            if (File.Exists(Path.Combine(Folder, "tree.armed"))) { Tree(false); File.Delete(Path.Combine(Folder, "tree.armed")); }
                            Check(PrQaSetup(Protected, true));
                            File.Delete(Ticket);
                            string id = new DirectoryInfo(Folder).Name;
                            Guid parsed;
                            if (Guid.TryParseExact(id, "D", out parsed)) {
                                using (var task = Start(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                                    "/Delete /TN ProxyRey-GuardQA-" + parsed.ToString("D") + " /F")) {
                                    if (!task.WaitForExit(10000) || task.ExitCode != 0) throw new Exception("QA task cleanup failed");
                                }
                            }
                        }
                    } else {
                        ipv6 = IPv6Control();
                        Check(PrQaSetup(Protected, false));
                        try {
                            bool tree = Tree(true);
                            if (tree) { File.WriteAllText(Path.Combine(Folder, "tree.armed"), "1"); TreeProbes("before-broker"); }
                            Matrix("before-broker", false);
                            Internet("before-broker", false, false);
                            using (var lease = Start(Protected, "lease")) {
                                try {
                                    if (lease.StandardOutput.ReadLine() != "ready") throw new Exception("lease unavailable");
                                    Matrix("broker-active", true);
                                    Internet("broker-active", true, false);
                                } finally { if (!lease.HasExited) lease.Kill(); lease.WaitForExit(); }
                            }
                            Matrix("after-termination", false);
                            Internet("after-termination", false, false);
                            if (tree) TreeProbes("after-termination");
                            File.WriteAllLines(Ticket, new[] { DateTime.UtcNow.ToString("o"), ipv6 ? "ipv6" : "ipv4" });
                        } catch {
                            if (File.Exists(Path.Combine(Folder, "tree.armed"))) { Tree(false); File.Delete(Path.Combine(Folder, "tree.armed")); }
                            Check(PrQaSetup(Protected, true)); throw;
                        }
                    }
                    log.WriteLine("PASS");
                    return 0;
                } catch (Exception e) { log.WriteLine("FAIL " + e); return 1; }
            }
        } catch (Exception e) { Console.WriteLine(e.Message); return 1; }
    }
}
