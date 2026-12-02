using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Pane.Services.Setup;

namespace Pane.Hosting;

// 在 App 构造函数中即安装 VEH：捕获 SEH 异常（含 0xC0000005 AccessViolation），写入 pane-crash.log。
internal static unsafe class SetupCrashDiagnostics
{
    static bool active;
    static nint handler;
    static int recording;
    internal static readonly string CrashLog = Path.Combine(Path.GetTempPath(), "pane-crash.log");
    public static void Install(string[] args)
    {
        active = true;  // 总是激活
        handler = AddVectoredExceptionHandler(1, &NativeException);
        if (handler == 0) TryLog("VEH hook failed: " + Marshal.GetLastWin32Error());
        else TryLog("VEH installed OK");
    }
    public static void Attach(Microsoft.UI.Xaml.Application app)
    {
        // 正常运行模式也需要 VEH，Install 已安装
    }
    static void TryLog(string msg)
    {
        try { File.AppendAllText(CrashLog, $"[VEH {DateTime.Now:HH:mm:ss.fff}] {msg}{Environment.NewLine}"); } catch {}
    }
    static bool Read<T>(nint address, out T value) where T : unmanaged
    {
        value = default;
        fixed (T* target = &value) return ReadProcessMemory(new nint(-1), address, target, (nuint)sizeof(T), out var read) && read == (nuint)sizeof(T);
    }
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    static int NativeException(nint pointers)
    {
        if (pointers == 0) return 0;
        if (Interlocked.Exchange(ref recording, 1) != 0) return 0;
        try
        {
            if (!Read(pointers, out nint record) || !Read(record, out uint code)) return 0;
            TryLog($"SEH code=0x{code:X8} record=0x{record:X} pointers=0x{pointers:X}");
            // 读取 EXCEPTION_RECORD
            if (Read(record + 8, out nint address)) TryLog($"  ExceptionAddress=0x{address:X}");
            if (Read(record + 16, out uint flags)) TryLog($"  ExceptionFlags=0x{flags:X}");
            if (code == 0xC0000005 && Read(record + 24, out uint paramCount) && paramCount >= 2 &&
                Read(record + 32, out nuint op) && Read(record + 40, out nint target))
            {
                TryLog($"  ACCESS_VIOLATION Op={op} Target=0x{target:X} ({(op==0?"read":op==1?"write":"exec")})");
            }
            if (Read(record + 48, out nint nextRecord) && nextRecord != 0)
                TryLog($"  nested record=0x{nextRecord:X}");
            // 读取 CONTEXT（偏移视平台而定，x64 CONTEXT 在 pointers+8）
            if (Read(pointers + 8, out nint ctx) && ctx != 0)
            {
                // x64 CONTEXT: RIP @ offset 0xF8 = 248, RSP @ 0xD8 = 216
                if (Read(ctx + 0xF8, out ulong rip)) TryLog($"  RIP=0x{rip:X16}");
                if (Read(ctx + 0xD8, out ulong rsp)) TryLog($"  RSP=0x{rsp:X16}");
                if (Read(ctx + 0xA0, out ulong rcx)) TryLog($"  RCX=0x{rcx:X16}");
                if (Read(ctx + 0xA8, out ulong rdx)) TryLog($"  RDX=0x{rdx:X16}");
                if (Read(ctx + 0xB0, out ulong r8)) TryLog($"  R8=0x{r8:X16}");
                if (Read(ctx + 0xB8, out ulong r9)) TryLog($"  R9=0x{r9:X16}");
            }
            // Stowed exception (WinRT 0xC000027B)
            if (code == 0xC000027B && Read(record + 24, out uint count) && count >= 2 &&
                Read(record + 32, out nuint number) && Read(record + 40, out nint entries))
            {
                for (int i = 0; i < (int)Math.Min(number, (nuint)8); i++)
                {
                    if (!Read(entries + i * 8, out nint entry) || !Read(entry, out uint size) || size < 32) continue;
                    if (!Read(entry + 4, out uint signature) || signature is not (0x53453031 or 0x53453032)) continue;
                    if (!Read(entry + 8, out int hr) || !Read(entry + 12, out uint form)) continue;
                    string message = $"Stowed#hr=0x{hr:X}";
                    if ((form & 3) == 2 && Read(entry + 16, out nint text))
                    {
                        var chars = new List<char>();
                        for (int j = 0; j < 1024 && Read(text + j * 2, out char c) && c != '\0'; j++) chars.Add(c);
                        if (chars.Count > 0) message = new string(chars.ToArray());
                    }
                    TryLog($"  stowed[{i}] {message}");
                }
            }
            TryLog(Environment.NewLine + "========== END OF CRASH ==========" + Environment.NewLine);
        }
        catch { }
        finally { Volatile.Write(ref recording, 0); }
        return 0;
    }
    [DllImport("kernel32.dll", SetLastError = true)] static extern nint AddVectoredExceptionHandler(uint first, delegate* unmanaged[Stdcall]<nint, int> callback);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(nint process, nint address, void* buffer, nuint size, out nuint read);
}
