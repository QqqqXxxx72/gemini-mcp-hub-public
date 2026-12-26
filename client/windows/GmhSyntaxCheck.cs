using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// Windows isolated JS static syntax checker helper (.NET Framework 4.x / x64).
// Protocol: GmhSyntaxCheck.exe <absolute-node.exe> <module|commonjs> <timeoutMs:100..30000>
// Reads raw JS bytes (0..262144 with EOF) from anonymous stdin pipe; runs node.exe inside an
// ephemeral zero-capability AppContainer + atomic PROC_THREAD_ATTRIBUTE_JOB_LIST
// KILL_ON_JOB_CLOSE Job Object (no breakaway, no fallback).
// stdout is always empty. stderr emits strictly one ASCII LF line on non-zero exit:
//   0: valid syntax (empty stderr)
//   1: SYNTAX <positive-line>\n   (confirmed SyntaxError only; no source leaked)
//   2: ERROR\n                    (invalid args/input, pipe/hard-check/infra failure)
//   3: TIMEOUT\n                  (exceeded deadline)
internal static partial class GmhSyntaxCheck
{
    private const int MaxInputBytes = 262144;
    private const int MaxOutputBytes = 65536;
    private const int MinTimeoutMs = 100;
    private const int MaxTimeoutMs = 30000;

    private const uint CREATE_SUSPENDED = 0x00000004;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint STARTF_USESTDHANDLES = 0x00000100;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = new IntPtr(0x00020002);
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_JOB_LIST = new IntPtr(0x0002000D);

    private const int PipeRunning = 0;
    private const int PipeOk = 1;
    private const int PipeBrokenPipe = 2;
    private const int PipeOverflow = 3;
    private const int PipeError = 4;

    private const int ERROR_BROKEN_PIPE = 109;
    private const int ERROR_NO_DATA = 232;

    private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
    private const uint JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200;
    private const uint JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800;
    private const uint JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    private const int JobObjectBasicAccountingInformation = 1;
    private const int JobObjectExtendedLimitInformation = 9;

    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int TokenGroupsClass = 2;
    private const int TokenPrivilegesClass = 3;
    private const int TokenTypeClass = 8;
    private const int TokenIntegrityLevelClass = 25;
    private const int TokenIsAppContainerClass = 29;
    private const int TokenCapabilitiesClass = 30;
    private const int TokenAppContainerSidClass = 31;

    private const uint WAIT_OBJECT_0 = 0x00000000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    private const uint FILE_READ_ATTRIBUTES = 0x0080;
    private const uint FILE_SHARE_READ_WRITE_DELETE = 0x0007;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

    private const string LowIntegritySid = "S-1-16-4096";
    private static readonly string[] NetworkCapSids = { "S-1-15-3-1", "S-1-15-3-2", "S-1-15-3-3" };
    private static readonly string[] EnvAllowlist =
    {
        "NO_COLOR", "NUMBER_OF_PROCESSORS", "OS", "PATH", "PROCESSOR_ARCHITECTURE",
        "SystemDrive", "SystemRoot", "WINDIR"
    };
    private static readonly string[] ForbiddenEnvFragments =
    {
        "KEY", "TOKEN", "SECRET", "PASS", "COOKIE", "AUTH", "CRED", "NODE_OPTIONS", "NODE_PATH"
    };

#if !GMH_PROJECT_TEST
    private static int Main(string[] args)
    {
        try
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return FailError();

            string nodeExe, kind, fixedArgs, safeCwd;
            int timeoutMs;
            if (!ParseAndValidateArgs(args, out nodeExe, out kind, out timeoutMs, out fixedArgs, out safeCwd))
            {
                return FailError();
            }

            var sw = Stopwatch.StartNew();

            byte[] sourceBytes;
            int readStatus = ReadStdinBoundedWithDeadline(MaxInputBytes, sw, timeoutMs, out sourceBytes);
            if (readStatus == 3) return FailTimeout();
            if (readStatus != 0) return FailError();

            return RunIsolatedCheck(nodeExe, fixedArgs, safeCwd, sourceBytes, sw, timeoutMs);
        }
        catch
        {
            return FailError();
        }
    }

    private static bool ParseAndValidateArgs(
        string[] args, out string nodeExe, out string kind, out int timeoutMs, out string fixedArgs, out string safeCwd)
    {
        nodeExe = kind = fixedArgs = safeCwd = null;
        timeoutMs = 0;

        if (args == null || args.Length != 3) return false;
        kind = args[1];
        if (!string.Equals(kind, "module", StringComparison.Ordinal) &&
            !string.Equals(kind, "commonjs", StringComparison.Ordinal))
        {
            return false;
        }

        string timeoutRaw = args[2];
        if (string.IsNullOrEmpty(timeoutRaw) || !Regex.IsMatch(timeoutRaw, @"^[1-9][0-9]{2,4}$")) return false;
        if (!int.TryParse(timeoutRaw, NumberStyles.None, CultureInfo.InvariantCulture, out timeoutMs)) return false;
        if (timeoutMs < MinTimeoutMs || timeoutMs > MaxTimeoutMs) return false;

        if (!ValidateLocalNodeExe(args[0], out nodeExe)) return false;

        string sysDir = Environment.SystemDirectory;
        if (string.IsNullOrEmpty(sysDir) || !Directory.Exists(sysDir) || HasReparseInChain(sysDir)) return false;
        safeCwd = Path.GetFullPath(sysDir);
        if (!FinalPathMatches(safeCwd, true, safeCwd)) return false;

        fixedArgs = string.Equals(kind, "module", StringComparison.Ordinal)
            ? "--check --input-type=module -"
            : "--check --input-type=commonjs -";
        return true;
    }
#endif

    private static bool ValidateLocalNodeExe(string raw, out string normalized)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        if (!Regex.IsMatch(raw, @"^[A-Za-z]:\\")) return false;
        if (raw.IndexOf(':', 2) >= 0) return false; // Block NTFS ADS
        if (raw.IndexOf('\0') >= 0) return false;

        string full;
        try { full = Path.GetFullPath(raw); }
        catch { return false; }

        if (!string.Equals(full, raw.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase)) return false;
        if (!full.EndsWith(@"\node.exe", StringComparison.OrdinalIgnoreCase)) return false;
        if (!File.Exists(full)) return false;
        if (HasReparseInChain(full)) return false;
        if (!FinalPathMatches(full, false, full)) return false;

        normalized = full;
        return true;
    }

    private static int ReadStdinBoundedWithDeadline(int maxBytes, Stopwatch sw, int timeoutMs, out byte[] data)
    {
        data = null;
        int readDone = 0; // 0=pending, 1=ok, 2=error, 3=overflow
        byte[] resultBuf = null;

        var reader = new Thread(() =>
        {
            try
            {
                using (var input = Console.OpenStandardInput())
                using (var ms = new MemoryStream())
                {
                    byte[] buf = new byte[16384];
                    int total = 0;
                    int n;
                    while ((n = input.Read(buf, 0, Math.Min(buf.Length, (maxBytes + 1) - total))) > 0)
                    {
                        total += n;
                        if (total > maxBytes)
                        {
                            Interlocked.Exchange(ref readDone, 3);
                            return;
                        }
                        ms.Write(buf, 0, n);
                    }
                    resultBuf = ms.ToArray();
                    Interlocked.Exchange(ref readDone, 1);
                }
            }
            catch
            {
                Interlocked.Exchange(ref readDone, 2);
            }
        });
        reader.IsBackground = true;
        reader.Start();

        while (Volatile.Read(ref readDone) == 0)
        {
            long rem = timeoutMs - sw.ElapsedMilliseconds;
            if (rem <= 0) return 3;
            reader.Join((int)Math.Min(15, rem));
        }

        int st = Volatile.Read(ref readDone);
        if (st != 1 || resultBuf == null || resultBuf.Length > maxBytes) return 2;
        data = resultBuf;
        return 0;
    }

#if !GMH_PROJECT_TEST
    private static int RunIsolatedCheck(string nodeExe, string fixedArgs, string safeCwd, byte[] sourceBytes, Stopwatch sw, int timeoutMs)
    {
        string envBlock = BuildMinimalEnvBlock();
        if (!ValidateEnvBlock(envBlock)) return FailError();

        IntPtr hJob = IntPtr.Zero, hAcToken = IntPtr.Zero, pAcSid = IntPtr.Zero;
        IntPtr hInR = IntPtr.Zero, hInW = IntPtr.Zero;
        IntPtr hOutR = IntPtr.Zero, hOutW = IntPtr.Zero;
        IntPtr hErrR = IntPtr.Zero, hErrW = IntPtr.Zero;
        IntPtr lpAttr = IntPtr.Zero, pHandleArr = IntPtr.Zero, pJobArr = IntPtr.Zero, pEnv = IntPtr.Zero;
        IntPtr hCapProc = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();

        try
        {
            hJob = CreateIsolatedJob();
            if (hJob == IntPtr.Zero) return FailError();

            if (!CreatePipesAndAttrList(hJob, out hInR, out hInW, out hOutR, out hOutW, out hErrR, out hErrW, out lpAttr, out pHandleArr, out pJobArr))
            {
                return FailError();
            }
            if (!VerifyPipeInheritFlags(hInR, hOutW, hErrW, hInW, hOutR, hErrR)) return FailError();

            string acName = "gmh.syntax." + RandomHex(12);
            if (DeriveAppContainerSidFromAppContainerName(acName, out pAcSid) != 0 || pAcSid == IntPtr.Zero)
            {
                return FailError();
            }
            string expectedAcSid = SidToString(pAcSid);
            if (string.IsNullOrEmpty(expectedAcSid) || !expectedAcSid.StartsWith("S-1-15-2-", StringComparison.Ordinal))
            {
                return FailError();
            }

            hAcToken = CreateZeroCapAcToken(pAcSid);
            if (hAcToken == IntPtr.Zero) return FailError();

            if (sw.ElapsedMilliseconds >= timeoutMs) return FailTimeout();

            pEnv = Marshal.StringToHGlobalUni(envBlock);
            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = hInR;
            si.StartupInfo.hStdOutput = hOutW;
            si.StartupInfo.hStdError = hErrW;
            si.lpAttributeList = lpAttr;

            var cmdLine = new StringBuilder("\"" + nodeExe + "\" " + fixedArgs);
            uint flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

            if (!CreateProcessAsUserW(hAcToken, nodeExe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, flags, pEnv, safeCwd, ref si, out pi))
            {
                return FailError();
            }

            // Close child pipe ends in parent immediately
            CloseSafe(ref hInR); CloseSafe(ref hOutW); CloseSafe(ref hErrW);

            // Fail-closed: child was atomically placed in hJob via PROC_THREAD_ATTRIBUTE_JOB_LIST.
            // Hard-verify Job membership, limits, handles, env, argv, and token BEFORE ResumeThread.
            if (!VerifyBeforeResume(hJob, pi.hProcess, pAcSid, expectedAcSid, fixedArgs, envBlock))
            {
                TerminateAndWait(pi.hProcess);
                return FailError();
            }

            hCapProc = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pi.dwProcessId);

            var outAcc = new BoundedBuffer(MaxOutputBytes);
            var errAcc = new BoundedBuffer(MaxOutputBytes);
            var outState = new PipeState();
            var errState = new PipeState();
            var inState = new PipeState();
            var overflowEvt = new ManualResetEventSlim(false);
            var tOut = new Thread(() => ReadPipeBounded(hOutR, outAcc, outState, overflowEvt)) { IsBackground = true };
            var tErr = new Thread(() => ReadPipeBounded(hErrR, errAcc, errState, overflowEvt)) { IsBackground = true };
            var tIn = new Thread(() => WriteStdinAll(ref hInW, sourceBytes, inState)) { IsBackground = true };
            tOut.Start();
            tErr.Start();

            if (ResumeThread(pi.hThread) == unchecked((uint)-1))
            {
                TerminateAndWait(pi.hProcess);
                return FailError();
            }
            tIn.Start();

            bool exited = false;
            bool timedOut = false;
            while (true)
            {
                if (overflowEvt.IsSet) break;
                long rem = timeoutMs - sw.ElapsedMilliseconds;
                if (rem <= 0) { timedOut = true; break; }
                uint wr = WaitForSingleObject(pi.hProcess, (uint)Math.Min(15, rem));
                if (wr == WAIT_OBJECT_0) { exited = true; break; }
            }

            if (!exited)
            {
                TerminateJobObject(hJob, 124);
                WaitForSingleObject(hCapProc != IntPtr.Zero ? hCapProc : pi.hProcess, 3000);
                WaitJobEmpty(hJob, 1500);
                CloseSafe(ref hJob);
                tIn.Join(500);
                tOut.Join(500);
                tErr.Join(500);
                overflowEvt.Dispose();
                return timedOut ? FailTimeout() : FailError();
            }

            uint exitCode;
            if (!GetExitCodeProcess(pi.hProcess, out exitCode)) return FailError();
            CloseSafe(ref hJob);

            bool inJoined = JoinWithDeadline(tIn, sw, timeoutMs);
            bool outJoined = JoinWithDeadline(tOut, sw, timeoutMs);
            bool errJoined = JoinWithDeadline(tErr, sw, timeoutMs);
            bool overflow = overflowEvt.IsSet || outAcc.Overflow || errAcc.Overflow;
            overflowEvt.Dispose();

            if (!inJoined || !outJoined || !errJoined)
            {
                return sw.ElapsedMilliseconds >= timeoutMs ? FailTimeout() : FailError();
            }

            int inCode = Volatile.Read(ref inState.Code);
            int outCode = Volatile.Read(ref outState.Code);
            int errCode = Volatile.Read(ref errState.Code);
            int written = Volatile.Read(ref inState.BytesTransferred);

            if (overflow || outCode != PipeOk || errCode != PipeOk || outAcc.TotalBytesSeen != 0)
            {
                return FailError();
            }

            if (exitCode == 0)
            {
                if (inCode != PipeOk || written != sourceBytes.Length || errAcc.TotalBytesSeen != 0)
                {
                    return FailError();
                }
                return 0;
            }

            if (exitCode == 1)
            {
                bool stdinAcceptable = (inCode == PipeOk && written == sourceBytes.Length) || inCode == PipeBrokenPipe;
                uint errLine;
                if (stdinAcceptable && TryParseConfirmedSyntaxError(errAcc.ToArray(), out errLine))
                {
                    WriteStderrAscii("SYNTAX " + errLine.ToString(CultureInfo.InvariantCulture) + "\n");
                    return 1;
                }
            }

            return FailError();
        }
        finally
        {
            if (hCapProc != IntPtr.Zero) CloseHandle(hCapProc);
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (hJob != IntPtr.Zero) { TerminateJobObject(hJob, 124); CloseHandle(hJob); }
            CloseSafe(ref hInR); CloseSafe(ref hInW);
            CloseSafe(ref hOutR); CloseSafe(ref hOutW);
            CloseSafe(ref hErrR); CloseSafe(ref hErrW);
            CloseSafe(ref hAcToken);
            if (pAcSid != IntPtr.Zero) FreeSid(pAcSid);
            if (lpAttr != IntPtr.Zero) { DeleteProcThreadAttributeList(lpAttr); Marshal.FreeHGlobal(lpAttr); }
            if (pHandleArr != IntPtr.Zero) Marshal.FreeHGlobal(pHandleArr);
            if (pJobArr != IntPtr.Zero) Marshal.FreeHGlobal(pJobArr);
            if (pEnv != IntPtr.Zero) Marshal.FreeHGlobal(pEnv);
        }
    }

    private static bool TryParseConfirmedSyntaxError(byte[] stderrBytes, out uint lineNumber)
    {
        lineNumber = 0;
        if (stderrBytes == null || stderrBytes.Length == 0) return false;
        string text;
        try { text = new UTF8Encoding(false, false).GetString(stderrBytes); }
        catch { return false; }

        string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        int headIdx = 0;
        // Node may emit a warning banner before [stdin]:<line> when ESM syntax appears in CommonJS mode.
        while (headIdx < lines.Length &&
               (Regex.IsMatch(lines[headIdx], @"^\(node:[0-9]+\) Warning: ") ||
                lines[headIdx] == "(Use `node --trace-warnings ...` to show where the warning was created)"))
        {
            headIdx++;
        }
        if (lines.Length - headIdx < 4) return false;

        Match head = Regex.Match(lines[headIdx], @"^\[stdin\]:([1-9][0-9]*)$");
        if (!head.Success) return false;

        uint parsed;
        if (!uint.TryParse(head.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)) return false;
        if (parsed == 0 || parsed > MaxInputBytes + 1) return false;

        // Require a real Node SyntaxError header line preceded by a blank separator line
        // so echoed JS source after [stdin]:<line> cannot spoof a SyntaxError.
        bool sawBlankAfterSource = false;
        for (int i = headIdx + 2; i < lines.Length; i++)
        {
            if (lines[i].Length == 0)
            {
                sawBlankAfterSource = true;
                continue;
            }
            if (sawBlankAfterSource)
            {
                if (Regex.IsMatch(lines[i], @"^SyntaxError(?::\s|$)"))
                {
                    lineNumber = parsed;
                    return true;
                }
                if (Regex.IsMatch(lines[i], @"^(?:Error|TypeError|ReferenceError|RangeError|URIError|EvalError)(?::\s|$)"))
                {
                    return false;
                }
                sawBlankAfterSource = false;
            }
        }
        return false;
    }

    private static bool VerifyBeforeResume(
        IntPtr hJob, IntPtr hProcess, IntPtr pExpectedAcSid, string expectedAcSidStr, string fixedArgs, string envBlock)
    {
        if (fixedArgs != "--check --input-type=module -" && fixedArgs != "--check --input-type=commonjs -") return false;
        return VerifySecurityCore(hJob, hProcess, pExpectedAcSid, expectedAcSidStr, envBlock, 0, 0);
    }
#endif

    private static bool VerifySecurityCore(
        IntPtr hJob, IntPtr hProcess, IntPtr pExpectedAcSid, string expectedAcSidStr, string envBlock,
        uint expectedActiveProcessLimit, ulong expectedJobMemoryLimit)
    {
        bool inJob;
        if (!IsProcessInJob(hProcess, hJob, out inJob) || !inJob) return false;

        uint limFlags, activeLimit;
        ulong jobMemLimit;
        if (!QueryJobLimitsEx(hJob, out limFlags, out activeLimit, out jobMemLimit)) return false;
        if ((limFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0) return false;
        if ((limFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)) != 0) return false;
        if (expectedActiveProcessLimit > 0)
        {
            if ((limFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) == 0 || activeLimit != expectedActiveProcessLimit) return false;
        }
        if (expectedJobMemoryLimit > 0)
        {
            if ((limFlags & JOB_OBJECT_LIMIT_JOB_MEMORY) == 0 || jobMemLimit != expectedJobMemoryLimit) return false;
        }

        uint handleCount;
        if (!GetProcessHandleCount(hProcess, out handleCount) || handleCount > 3) return false;

        if (!ValidateEnvBlock(envBlock)) return false;

        IntPtr hTok = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out hTok)) return false;

            uint tokType;
            if (!QueryTokenDword(hTok, TokenTypeClass, out tokType) || tokType != 1) return false;

            uint isAc;
            if (!QueryTokenDword(hTok, TokenIsAppContainerClass, out isAc) || isAc == 0) return false;

            IntPtr acBuf, pActualSid;
            string actualSidStr;
            if (!QueryTokenAcSid(hTok, out pActualSid, out actualSidStr, out acBuf)) return false;
            try
            {
                if (pActualSid == IntPtr.Zero || !IsValidSid(pActualSid) || !EqualSid(pActualSid, pExpectedAcSid)) return false;
                if (!string.Equals(actualSidStr, expectedAcSidStr, StringComparison.OrdinalIgnoreCase)) return false;
            }
            finally
            {
                if (acBuf != IntPtr.Zero) Marshal.FreeHGlobal(acBuf);
            }

            string ilSid;
            if (!QueryTokenSingleSid(hTok, TokenIntegrityLevelClass, out ilSid)) return false;
            if (!string.Equals(ilSid, LowIntegritySid, StringComparison.OrdinalIgnoreCase)) return false;

            List<string> caps, groups, privs;
            if (!QueryTokenSidList(hTok, TokenCapabilitiesClass, out caps) || caps.Count != 0) return false;
            if (!QueryTokenSidList(hTok, TokenGroupsClass, out groups)) return false;
            foreach (string g in groups)
            {
                foreach (string nc in NetworkCapSids)
                {
                    if (string.Equals(g, nc, StringComparison.OrdinalIgnoreCase)) return false;
                }
            }

            if (!QueryEnabledPrivs(hTok, out privs)) return false;
            foreach (string pv in privs)
            {
                if (!string.Equals(pv, "SeChangeNotifyPrivilege", StringComparison.OrdinalIgnoreCase)) return false;
            }

            return true;
        }
        finally
        {
            CloseSafe(ref hTok);
        }
    }

    private static string BuildMinimalEnvBlock()
    {
        string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "NO_COLOR", "1" },
            { "NUMBER_OF_PROCESSORS", Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture) },
            { "OS", "Windows_NT" },
            { "PATH", Path.Combine(sysRoot, "System32") },
            { "PROCESSOR_ARCHITECTURE", "AMD64" },
            { "SystemDrive", Path.GetPathRoot(sysRoot).TrimEnd('\\') },
            { "SystemRoot", sysRoot },
            { "WINDIR", sysRoot },
        };
        var sb = new StringBuilder();
        foreach (var kv in env) sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        sb.Append('\0');
        return sb.ToString();
    }

    private static bool ValidateEnvBlock(string envBlock)
    {
        if (string.IsNullOrEmpty(envBlock) || !envBlock.EndsWith("\0\0", StringComparison.Ordinal)) return false;
        string body = envBlock.Substring(0, envBlock.Length - 2);
        foreach (string entry in body.Split('\0'))
        {
            int eq = entry.IndexOf('=');
            if (eq <= 0) return false;
            string key = entry.Substring(0, eq);
            bool allowed = false;
            for (int i = 0; i < EnvAllowlist.Length; i++)
            {
                if (string.Equals(EnvAllowlist[i], key, StringComparison.OrdinalIgnoreCase)) { allowed = true; break; }
            }
            if (!allowed) return false;
            string up = key.ToUpperInvariant();
            foreach (string frag in ForbiddenEnvFragments)
            {
                if (up.Contains(frag)) return false;
            }
        }
        return true;
    }

    private sealed class BoundedBuffer
    {
        private readonly int _cap;
        private readonly MemoryStream _ms = new MemoryStream();
        public int TotalBytesSeen { get; private set; }
        public bool Overflow { get; private set; }

        public BoundedBuffer(int cap) { _cap = cap; }

        public void Append(byte[] buf, int offset, int count)
        {
            if (count <= 0) return;
            TotalBytesSeen += count;
            int rem = _cap - (int)_ms.Length;
            if (rem > 0) _ms.Write(buf, offset, Math.Min(count, rem));
            if (TotalBytesSeen > _cap) Overflow = true;
        }

        public byte[] ToArray() { return _ms.ToArray(); }
    }

    private sealed class PipeState
    {
        public int Code; // PipeRunning | PipeOk | PipeBrokenPipe | PipeOverflow | PipeError
        public int BytesTransferred;
    }

    private static void ReadPipeBounded(IntPtr hPipe, BoundedBuffer acc, PipeState state, ManualResetEventSlim overflowEvt)
    {
        try
        {
            using (var fs = new FileStream(new SafeFileHandle(hPipe, false), FileAccess.Read))
            {
                byte[] buf = new byte[4096];
                int n;
                while ((n = fs.Read(buf, 0, buf.Length)) > 0)
                {
                    acc.Append(buf, 0, n);
                    Volatile.Write(ref state.BytesTransferred, acc.TotalBytesSeen);
                    if (acc.Overflow)
                    {
                        Volatile.Write(ref state.Code, PipeOverflow);
                        overflowEvt.Set();
                        return;
                    }
                }
            }
            Volatile.Write(ref state.Code, PipeOk);
        }
        catch
        {
            Volatile.Write(ref state.Code, PipeError);
        }
    }

    private static void WriteStdinAll(ref IntPtr hInW, byte[] data, PipeState state)
    {
        IntPtr local = Interlocked.Exchange(ref hInW, IntPtr.Zero);
        if (local == IntPtr.Zero)
        {
            Volatile.Write(ref state.Code, PipeError);
            return;
        }
        try
        {
            using (var fs = new FileStream(new SafeFileHandle(local, true), FileAccess.Write))
            {
                int off = 0;
                while (off < data.Length)
                {
                    int chunk = Math.Min(16384, data.Length - off);
                    fs.Write(data, off, chunk);
                    off += chunk;
                    Volatile.Write(ref state.BytesTransferred, off);
                }
                fs.Flush();
            }
            Volatile.Write(ref state.Code, PipeOk);
        }
        catch (IOException ex)
        {
            int w32 = ex.HResult & 0xFFFF;
            if (w32 == ERROR_BROKEN_PIPE || w32 == ERROR_NO_DATA)
            {
                Volatile.Write(ref state.Code, PipeBrokenPipe);
            }
            else
            {
                Volatile.Write(ref state.Code, PipeError);
            }
        }
        catch
        {
            Volatile.Write(ref state.Code, PipeError);
        }
    }

    private static IntPtr CreateIsolatedJob()
    {
        return CreateConfiguredJob(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0, 0);
    }

    private static IntPtr CreateConfiguredJob(uint limitFlags, uint activeProcessLimit, ulong jobMemoryLimitBytes)
    {
        IntPtr h = CreateJobObjectW(IntPtr.Zero, null);
        if (h == IntPtr.Zero) return IntPtr.Zero;
        var jeli = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        jeli.BasicLimitInformation.LimitFlags = limitFlags;
        if (activeProcessLimit > 0) jeli.BasicLimitInformation.ActiveProcessLimit = activeProcessLimit;
        if (jobMemoryLimitBytes > 0) jeli.JML = new UIntPtr(jobMemoryLimitBytes);
        int sz = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
        IntPtr p = Marshal.AllocHGlobal(sz);
        try
        {
            Marshal.StructureToPtr(jeli, p, false);
            if (!SetInformationJobObject(h, JobObjectExtendedLimitInformation, p, (uint)sz))
            {
                CloseHandle(h);
                return IntPtr.Zero;
            }
            return h;
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    private static bool CreatePipesAndAttrList(
        IntPtr hJob,
        out IntPtr hInR, out IntPtr hInW, out IntPtr hOutR, out IntPtr hOutW, out IntPtr hErrR, out IntPtr hErrW,
        out IntPtr lpAttr, out IntPtr pArr, out IntPtr pJobArr)
    {
        hInR = hInW = hOutR = hOutW = hErrR = hErrW = lpAttr = pArr = pJobArr = IntPtr.Zero;
        if (hJob == IntPtr.Zero) return false;
        var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
        if (!CreatePipe(out hInR, out hInW, ref sa, 0) ||
            !CreatePipe(out hOutR, out hOutW, ref sa, 0) ||
            !CreatePipe(out hErrR, out hErrW, ref sa, 0)) return false;
        if (!SetHandleInformation(hInW, HANDLE_FLAG_INHERIT, 0) ||
            !SetHandleInformation(hOutR, HANDLE_FLAG_INHERIT, 0) ||
            !SetHandleInformation(hErrR, HANDLE_FLAG_INHERIT, 0)) return false;
        IntPtr sz = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref sz);
        lpAttr = Marshal.AllocHGlobal(sz);
        if (!InitializeProcThreadAttributeList(lpAttr, 2, 0, ref sz)) return false;
        IntPtr[] hs = { hInR, hOutW, hErrW };
        pArr = Marshal.AllocHGlobal(hs.Length * IntPtr.Size);
        for (int i = 0; i < hs.Length; i++) Marshal.WriteIntPtr(pArr, i * IntPtr.Size, hs[i]);
        if (!UpdateProcThreadAttribute(lpAttr, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, pArr, new IntPtr(hs.Length * IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
        {
            return false;
        }
        pJobArr = Marshal.AllocHGlobal(IntPtr.Size);
        Marshal.WriteIntPtr(pJobArr, hJob);
        return UpdateProcThreadAttribute(lpAttr, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, pJobArr, new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero);
    }

    private static bool VerifyPipeInheritFlags(IntPtr inR, IntPtr outW, IntPtr errW, IntPtr inW, IntPtr outR, IntPtr errR)
    {
        if (inR == IntPtr.Zero || outW == IntPtr.Zero || errW == IntPtr.Zero) return false;
        if (inR == outW || inR == errW || outW == errW) return false;
        uint f;
        return GetHandleInformation(inR, out f) && (f & HANDLE_FLAG_INHERIT) != 0
            && GetHandleInformation(outW, out f) && (f & HANDLE_FLAG_INHERIT) != 0
            && GetHandleInformation(errW, out f) && (f & HANDLE_FLAG_INHERIT) != 0
            && GetHandleInformation(inW, out f) && (f & HANDLE_FLAG_INHERIT) == 0
            && GetHandleInformation(outR, out f) && (f & HANDLE_FLAG_INHERIT) == 0
            && GetHandleInformation(errR, out f) && (f & HANDLE_FLAG_INHERIT) == 0;
    }

    private static IntPtr CreateZeroCapAcToken(IntPtr pSid)
    {
        IntPtr hCur = IntPtr.Zero, hAc = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, out hCur)) return IntPtr.Zero;
            var caps = new SECURITY_CAPABILITIES { AppContainerSid = pSid };
            if (!CreateAppContainerToken(hCur, ref caps, out hAc)) return IntPtr.Zero;
            IntPtr r = hAc; hAc = IntPtr.Zero; return r;
        }
        finally { CloseSafe(ref hCur); CloseSafe(ref hAc); }
    }

    private static void WaitJobEmpty(IntPtr hJob, int maxMs)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < maxMs)
        {
            uint active;
            if (QueryJobActive(hJob, out active) && active == 0) return;
            Thread.Sleep(15);
        }
    }

    private static bool QueryJobLimitsEx(IntPtr hJob, out uint flags, out uint activeLimit, out ulong jobMemLimit)
    {
        flags = 0;
        activeLimit = 0;
        jobMemLimit = 0;
        int sz = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
        IntPtr p = Marshal.AllocHGlobal(sz);
        try
        {
            uint r;
            if (!QueryInformationJobObject(hJob, JobObjectExtendedLimitInformation, p, (uint)sz, out r)) return false;
            var info = (JOBOBJECT_EXTENDED_LIMIT_INFORMATION)Marshal.PtrToStructure(p, typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            flags = info.BasicLimitInformation.LimitFlags;
            activeLimit = info.BasicLimitInformation.ActiveProcessLimit;
            jobMemLimit = info.JML.ToUInt64();
            return true;
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    private static bool QueryJobActive(IntPtr hJob, out uint active)
    {
        active = 0;
        int sz = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
        IntPtr p = Marshal.AllocHGlobal(sz);
        try
        {
            uint r;
            if (!QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, p, (uint)sz, out r)) return false;
            active = ((JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(p, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION))).ActiveProcesses;
            return true;
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    private static bool QueryTokenDword(IntPtr hTok, int cls, out uint val)
    {
        val = 0;
        IntPtr b = Marshal.AllocHGlobal(4);
        try { uint r; if (!GetTokenInformation(hTok, cls, b, 4, out r) || r < 4) return false; val = unchecked((uint)Marshal.ReadInt32(b)); return true; }
        finally { Marshal.FreeHGlobal(b); }
    }

    private static bool QueryTokenSingleSid(IntPtr hTok, int cls, out string sid)
    {
        sid = null;
        uint l = 0;
        if ((!GetTokenInformation(hTok, cls, IntPtr.Zero, 0, out l) && Marshal.GetLastWin32Error() != ERROR_INSUFFICIENT_BUFFER) || l == 0) return false;
        IntPtr b = Marshal.AllocHGlobal((int)l);
        try
        {
            if (!GetTokenInformation(hTok, cls, b, l, out l)) return false;
            sid = SidToString(((SID_AND_ATTRIBUTES)Marshal.PtrToStructure(b, typeof(SID_AND_ATTRIBUTES))).Sid);
            return !string.IsNullOrEmpty(sid);
        }
        finally { Marshal.FreeHGlobal(b); }
    }

    private static bool QueryTokenAcSid(IntPtr hTok, out IntPtr pSid, out string sid, out IntPtr buf)
    {
        pSid = IntPtr.Zero; sid = null; buf = IntPtr.Zero;
        uint l = 0;
        if ((!GetTokenInformation(hTok, TokenAppContainerSidClass, IntPtr.Zero, 0, out l) && Marshal.GetLastWin32Error() != ERROR_INSUFFICIENT_BUFFER) || l == 0) return false;
        buf = Marshal.AllocHGlobal((int)l);
        if (!GetTokenInformation(hTok, TokenAppContainerSidClass, buf, l, out l)) { Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; return false; }
        pSid = Marshal.ReadIntPtr(buf);
        if (pSid != IntPtr.Zero) sid = SidToString(pSid);
        return true;
    }

    private static bool QueryTokenSidList(IntPtr hTok, int cls, out List<string> sids)
    {
        sids = new List<string>();
        uint l = 0;
        if (!GetTokenInformation(hTok, cls, IntPtr.Zero, 0, out l) && Marshal.GetLastWin32Error() != ERROR_INSUFFICIENT_BUFFER) return false;
        if (l == 0) l = 16;
        IntPtr b = Marshal.AllocHGlobal((int)l);
        try
        {
            if (!GetTokenInformation(hTok, cls, b, l, out l)) return false;
            int n = Marshal.ReadInt32(b);
            IntPtr a = IntPtr.Add(b, IntPtr.Size);
            int sz = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
            for (int i = 0; i < n; i++)
            {
                string s = SidToString(((SID_AND_ATTRIBUTES)Marshal.PtrToStructure(IntPtr.Add(a, i * sz), typeof(SID_AND_ATTRIBUTES))).Sid);
                if (!string.IsNullOrEmpty(s)) sids.Add(s);
            }
            return true;
        }
        finally { Marshal.FreeHGlobal(b); }
    }

    private static bool QueryEnabledPrivs(IntPtr hTok, out List<string> privs)
    {
        privs = new List<string>();
        uint l = 0;
        if (!GetTokenInformation(hTok, TokenPrivilegesClass, IntPtr.Zero, 0, out l) && Marshal.GetLastWin32Error() != ERROR_INSUFFICIENT_BUFFER) return false;
        if (l == 0) return true;
        IntPtr b = Marshal.AllocHGlobal((int)l);
        try
        {
            if (!GetTokenInformation(hTok, TokenPrivilegesClass, b, l, out l)) return false;
            int n = Marshal.ReadInt32(b);
            int sz = Marshal.SizeOf(typeof(LUID_AND_ATTRIBUTES));
            for (int i = 0; i < n; i++)
            {
                var laa = (LUID_AND_ATTRIBUTES)Marshal.PtrToStructure(IntPtr.Add(b, 4 + i * sz), typeof(LUID_AND_ATTRIBUTES));
                if ((laa.Attributes & SE_PRIVILEGE_ENABLED) != 0)
                {
                    var sb = new StringBuilder(128); uint c = 128;
                    if (LookupPrivilegeNameW(null, ref laa.Luid, sb, ref c)) privs.Add(sb.ToString());
                }
            }
            return true;
        }
        finally { Marshal.FreeHGlobal(b); }
    }

    private static bool HasReparseInChain(string fullPath)
    {
        string root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root)) return true;
        string cur = root;
        foreach (string part in fullPath.Substring(root.Length).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
        {
            cur = Path.Combine(cur, part);
            if (File.Exists(cur) || Directory.Exists(cur))
            {
                try { if ((File.GetAttributes(cur) & FileAttributes.ReparsePoint) != 0) return true; }
                catch { return true; }
            }
        }
        return false;
    }

    private static bool FinalPathMatches(string path, bool isDir, string expected)
    {
        uint flags = isDir ? FILE_FLAG_BACKUP_SEMANTICS : 0;
        using (var h = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero))
        {
            if (h.IsInvalid) return false;
            var sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
            if (n == 0 || n >= sb.Capacity) return false;
            string fp = sb.ToString();
            if (fp.StartsWith(@"\\?\", StringComparison.Ordinal)) fp = fp.Substring(4);
            return string.Equals(fp.TrimEnd('\\'), expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }
    }

    private static void TerminateAndWait(IntPtr hProc)
    {
        TerminateProcess(hProc, 125);
        WaitForSingleObject(hProc, 3000);
    }

    private static bool JoinWithDeadline(Thread t, Stopwatch sw, int timeoutMs)
    {
        long rem = timeoutMs - sw.ElapsedMilliseconds;
        if (rem <= 0) return t.Join(0);
        return t.Join((int)Math.Min(int.MaxValue, rem));
    }

    private static string SidToString(IntPtr pSid)
    {
        if (pSid == IntPtr.Zero) return null;
        IntPtr ptr;
        if (!ConvertSidToStringSidW(pSid, out ptr)) return null;
        try { return Marshal.PtrToStringUni(ptr); }
        finally { LocalFree(ptr); }
    }

    private static string RandomHex(int byteLen)
    {
        byte[] b = new byte[byteLen];
        using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
        var sb = new StringBuilder(byteLen * 2);
        foreach (byte x in b) sb.Append(x.ToString("x2"));
        return sb.ToString();
    }

    private static void WriteStderrAscii(string line)
    {
        byte[] b = Encoding.ASCII.GetBytes(line);
        using (Stream s = Console.OpenStandardError())
        {
            s.Write(b, 0, b.Length);
            s.Flush();
        }
    }

    private static int FailError() { WriteStderrAscii("ERROR\n"); return 2; }
    private static int FailTimeout() { WriteStderrAscii("TIMEOUT\n"); return 3; }
    private static void CloseSafe(ref IntPtr h) { if (h != IntPtr.Zero) { CloseHandle(h); h = IntPtr.Zero; } }

    #region Win32 Structs & P/Invoke
    [StructLayout(LayoutKind.Sequential)] private struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle; public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public ushort wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
    [StructLayout(LayoutKind.Sequential)] private struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }
    [StructLayout(LayoutKind.Sequential)] private struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid, Capabilities; public uint CapabilityCount, Reserved; }
    [StructLayout(LayoutKind.Sequential)] private struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)] private struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinWS, MaxWS; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IO_COUNTERS { public ulong R, W, O, RT, WT, OT; }
    [StructLayout(LayoutKind.Sequential)] private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr PML, JML, PeakP, PeakJ; }
    [StructLayout(LayoutKind.Sequential)] private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION { public long TotalUserTime, TotalKernelTime, ThisPeriodUserTime, ThisPeriodKernelTime; public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses; }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint n);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetHandleInformation(IntPtr h, uint m, uint f);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetHandleInformation(IntPtr h, out uint f);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessHandleCount(IntPtr h, out uint c);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool InitializeProcThreadAttributeList(IntPtr l, int c, int f, ref IntPtr sz);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr cb, IntPtr pv, IntPtr rs);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern void DeleteProcThreadAttributeList(IntPtr l);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool CreateProcessAsUserW(IntPtr tok, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, [MarshalAs(UnmanagedType.Bool)] bool inh, uint fl, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern IntPtr CreateJobObjectW(IntPtr a, string n);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(IntPtr j, int c, IntPtr i, uint cb);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool QueryInformationJobObject(IntPtr j, int c, IntPtr i, uint cb, out uint rl);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool IsProcessInJob(IntPtr p, IntPtr j, [MarshalAs(UnmanagedType.Bool)] out bool r);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateJobObject(IntPtr j, uint ec);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(IntPtr p, uint ec);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr p, out uint ec);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint acc, [MarshalAs(UnmanagedType.Bool)] bool inh, uint pid);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr p, uint acc, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(IntPtr t, int c, IntPtr i, uint l, out uint rl);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool ConvertSidToStringSidW(IntPtr s, out IntPtr p);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsValidSid(IntPtr s);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EqualSid(IntPtr a, IntPtr b);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern IntPtr FreeSid(IntPtr s);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LookupPrivilegeNameW(string sys, ref LUID luid, StringBuilder n, ref uint c);
    [DllImport("kernelbase.dll", SetLastError = true)] private static extern bool CreateAppContainerToken(IntPtr tok, ref SECURITY_CAPABILITIES sc, out IntPtr acTok);
    [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateFileW(string path, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr tpl);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint cch, uint flags);
    #endregion
}
