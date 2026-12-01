using System;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using ProxyRey;

internal static class WireTest
{
    [DllImport("ProxyReyGuardCtl.dll", ExactSpelling = true)]
    private static extern uint PrValidatePolicy(ref Guid id, byte[] account, byte[] rules, uint size);
    [DllImport("GuardQA.dll", ExactSpelling = true)]
    private static extern uint PrQaValidateInterface(uint index);
    static int Main()
    {
        var settings = new Settings();
        settings.Rules.Add(new ApplicationRule { Path = @"C:\Apps\Правило.exe", Children = true, Policy = new Policy { Action = "proxy" } });
        settings.Rules.Add(new ApplicationRule { Path = @"C:\Apps\StandAlone.exe", Policy = new Policy { Action = "direct" } });
        byte[] rules = KillSwitch.Encode(settings);
        if (BitConverter.ToUInt32(rules, 4) != rules.Length || BitConverter.ToUInt32(rules, 8) != 2 ||
            BitConverter.ToUInt32(rules, 20) != 3 || (rules.Length & 3) != 0) return 1;
        var account = new RawSecurityDescriptor("D:(A;;CC;;;S-1-5-21-14821029-30109211-31990339-53879)");
        var descriptor = new byte[account.BinaryLength];
        account.GetBinaryForm(descriptor, 0);
        var id = Guid.NewGuid();
        uint result = PrValidatePolicy(ref id, descriptor, rules, (uint)rules.Length);
        Console.WriteLine("8 proposed IPv4/IPv6 boot and persistent filters, aborted transaction: 0x{0:X8}", result);
        if (result != 0) return 1;
        rules[0] = 0;
        if (PrValidatePolicy(ref id, descriptor, rules, (uint)rules.Length) != 87) return 1;
        result = PrQaValidateInterface((uint)NetworkInterface.LoopbackInterfaceIndex);
        Console.WriteLine("tunnel LUID and broker filter validation, aborted transaction: 0x{0:X8}", result);
        return result == 0 ? 0 : 1;
    }
}
