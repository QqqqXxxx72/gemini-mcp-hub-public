#if GMH_PROJECT_TEST
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// Isolated Windows in-memory multi-module test runner helper (.NET Framework 4.x / x64).
// Compiled together with GmhSyntaxCheck.cs using /define:GMH_PROJECT_TEST and embedded
// resource GmhProjectTest.runner.js (GmhSyntaxCheck.exe never includes this file).
//
// Protocol: GmhProjectTest.exe <absolute-node.exe> <timeoutMs:100..10000>
// stdin: UTF-8 JSON { "entry": "<rel>", "modules": [ { "path": "<rel>", "source": "<str>" } ] }, <= 262144 B
// stdout: always empty
// stderr: strictly single ASCII LF line:
//   exit 0: RESULT <passed> 0\n          (1 <= passed <= 10000)
//   exit 1: RESULT <passed> <failed>\n   (failed >= 1, 1 <= passed + failed <= 10000)
//   exit 2: ERROR\n                      (invalid input, loader/runtime/TAP/infra error)
//   exit 3: TIMEOUT\n                    (exceeded deadline)
internal static partial class GmhSyntaxCheck
{
    private const int TestMinTimeoutMs = 100;
    private const int TestMaxTimeoutMs = 10000;
    private const int TestMaxModules = 17; // 1 entry + up to 16 impl modules
    private const int TestMaxModuleBytes = 65536;
    private const int TestMaxPathLen = 120;
    private const int TestMaxOutputBytes = 1048576; // 1 MiB cap for TAP stream
    private const int TestMaxCount = 10000;
    private const uint TestActiveProcessLimit = 1;
    private const ulong TestJobMemoryLimitBytes = 256UL * 1024UL * 1024UL;
    private const string TestFixedNodeArgs = "--permission --no-addons --test-reporter=tap --input-type=commonjs -";
    private const string RunnerResourceName = "GmhProjectTest.runner.js";

    private static readonly Regex SafeModulePathRe = new Regex(@"^[A-Za-z0-9_./-]+$", RegexOptions.CultureInvariant);
    private static readonly string[] ReservedDevices =
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static int Main(string[] args)
    {
        try
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return FailError();

            string nodeExe, safeCwd;
            int timeoutMs;
            if (!ParseProjectTestArgs(args, out nodeExe, out timeoutMs, out safeCwd))
            {
                return FailError();
            }

            var sw = Stopwatch.StartNew();

            byte[] payloadBytes;
            int readStatus = ReadStdinBoundedWithDeadline(MaxInputBytes, sw, timeoutMs, out payloadBytes);
            if (readStatus == 3) return FailTimeout();
            if (readStatus != 0 || payloadBytes.Length == 0) return FailError();

            if (!ValidateProjectPayloadJson(payloadBytes))
            {
                return FailError();
            }

            string runnerJs = LoadEmbeddedRunner();
            if (string.IsNullOrEmpty(runnerJs)) return FailError();

            string bootstrap = "const __GMH_B64__=\"" + Convert.ToBase64String(payloadBytes) + "\";\n" + runnerJs;
            byte[] bootstrapBytes = new UTF8Encoding(false).GetBytes(bootstrap);

            return RunIsolatedProjectTest(nodeExe, safeCwd, bootstrapBytes, sw, timeoutMs);
        }
        catch
        {
            return FailError();
        }
    }

    private static bool ParseProjectTestArgs(string[] args, out string nodeExe, out int timeoutMs, out string safeCwd)
    {
        nodeExe = safeCwd = null;
        timeoutMs = 0;

        if (args == null || args.Length != 2) return false;

        string timeoutRaw = args[1];
        if (string.IsNullOrEmpty(timeoutRaw) || !Regex.IsMatch(timeoutRaw, @"^[1-9][0-9]{2,4}$")) return false;
        if (!int.TryParse(timeoutRaw, NumberStyles.None, CultureInfo.InvariantCulture, out timeoutMs)) return false;
        if (timeoutMs < TestMinTimeoutMs || timeoutMs > TestMaxTimeoutMs) return false;

        if (!ValidateLocalNodeExe(args[0], out nodeExe)) return false;

        string sysDir = Environment.SystemDirectory;
        if (string.IsNullOrEmpty(sysDir) || !Directory.Exists(sysDir) || HasReparseInChain(sysDir)) return false;
        safeCwd = Path.GetFullPath(sysDir);
        return FinalPathMatches(safeCwd, true, safeCwd);
    }

    private static string LoadEmbeddedRunner()
    {
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(RunnerResourceName))
        {
            if (s == null) return null;
            using (var sr = new StreamReader(s, new UTF8Encoding(false, true)))
            {
                return sr.ReadToEnd();
            }
        }
    }

    private static int RunIsolatedProjectTest(string nodeExe, string safeCwd, byte[] bootstrapBytes, Stopwatch sw, int timeoutMs)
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
            uint jobFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_MEMORY;
            hJob = CreateConfiguredJob(jobFlags, TestActiveProcessLimit, TestJobMemoryLimitBytes);
            if (hJob == IntPtr.Zero) return FailError();

            if (!CreatePipesAndAttrList(hJob, out hInR, out hInW, out hOutR, out hOutW, out hErrR, out hErrW, out lpAttr, out pHandleArr, out pJobArr))
            {
                return FailError();
            }
            if (!VerifyPipeInheritFlags(hInR, hOutW, hErrW, hInW, hOutR, hErrR)) return FailError();

            string acName = "gmh.ptest." + RandomHex(12);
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

            var cmdLine = new StringBuilder("\"" + nodeExe + "\" " + TestFixedNodeArgs);
            uint flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

            if (!CreateProcessAsUserW(hAcToken, nodeExe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, flags, pEnv, safeCwd, ref si, out pi))
            {
                return FailError();
            }

            CloseSafe(ref hInR); CloseSafe(ref hOutW); CloseSafe(ref hErrW);

            if (!VerifySecurityCore(hJob, pi.hProcess, pAcSid, expectedAcSid, envBlock, TestActiveProcessLimit, TestJobMemoryLimitBytes))
            {
                TerminateAndWait(pi.hProcess);
                return FailError();
            }

            hCapProc = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pi.dwProcessId);

            var outAcc = new BoundedBuffer(TestMaxOutputBytes);
            var errAcc = new BoundedBuffer(MaxOutputBytes);
            var outState = new PipeState();
            var errState = new PipeState();
            var inState = new PipeState();
            var overflowEvt = new ManualResetEventSlim(false);
            var tOut = new Thread(() => ReadPipeBounded(hOutR, outAcc, outState, overflowEvt)) { IsBackground = true };
            var tErr = new Thread(() => ReadPipeBounded(hErrR, errAcc, errState, overflowEvt)) { IsBackground = true };
            var tIn = new Thread(() => WriteStdinAll(ref hInW, bootstrapBytes, inState)) { IsBackground = true };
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
                if (WaitForSingleObject(pi.hProcess, (uint)Math.Min(15, rem)) == WAIT_OBJECT_0) { exited = true; break; }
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

            bool inJ = JoinWithDeadline(tIn, sw, timeoutMs);
            bool outJ = JoinWithDeadline(tOut, sw, timeoutMs);
            bool errJ = JoinWithDeadline(tErr, sw, timeoutMs);
            bool overflow = overflowEvt.IsSet || outAcc.Overflow || errAcc.Overflow;
            overflowEvt.Dispose();

            if (!inJ || !outJ || !errJ)
            {
                return sw.ElapsedMilliseconds >= timeoutMs ? FailTimeout() : FailError();
            }

            int inCode = Volatile.Read(ref inState.Code);
            int outCode = Volatile.Read(ref outState.Code);
            int errCode = Volatile.Read(ref errState.Code);
            int written = Volatile.Read(ref inState.BytesTransferred);

            if (overflow || inCode != PipeOk || written != bootstrapBytes.Length ||
                outCode != PipeOk || errCode != PipeOk || errAcc.TotalBytesSeen != 0)
            {
                return FailError();
            }

            if (exitCode != 0 && exitCode != 1) return FailError();

            int passed, failed;
            if (!TryParseStrictTap(outAcc.ToArray(), exitCode, out passed, out failed))
            {
                return FailError();
            }

            WriteStderrAscii("RESULT " + passed.ToString(CultureInfo.InvariantCulture) + " " + failed.ToString(CultureInfo.InvariantCulture) + "\n");
            return exitCode == 0 ? 0 : 1;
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

    // Strictly parses Node v24 TAP v13 output (supporting nested describe/it suites).
    // Rejects empty output, non-TAP noise, missing/duplicate summaries, SKIP/TODO,
    // cancelled tests, count mismatches, and exitCode inconsistencies.
    private sealed class TapFrame
    {
        public int Depth;
        public int NextIndex = 1;
        public bool ExpectYaml;
        public bool InYaml;
        public bool PendingOk;
        public string CurType;
    }

    private static bool TryParseStrictTap(byte[] stdoutBytes, uint exitCode, out int passed, out int failed)
    {
        passed = 0;
        failed = 0;
        if (stdoutBytes == null || stdoutBytes.Length == 0) return false;

        string text;
        try { text = new UTF8Encoding(false, true).GetString(stdoutBytes); }
        catch { return false; }

        if (text.IndexOf('\0') >= 0) return false;
        string normalized = text.Replace("\r\n", "\n");
        if (normalized.IndexOf('\r') >= 0) return false;
        if (!normalized.EndsWith("\n", StringComparison.Ordinal)) return false;

        string[] lines = normalized.Split('\n');
        // Strip single empty element after final '\n'
        int lineCount = lines.Length - 1;
        if (lineCount < 10) return false;
        if (!string.Equals(lines[0], "TAP version 13", StringComparison.Ordinal)) return false;

        var stack = new List<TapFrame>();
        stack.Add(new TapFrame { Depth = 0 });
        int leafPass = 0, leafFail = 0, suiteCount = 0;
        int idx = 1;
        bool topDone = false;

        while (idx < lineCount && !topDone)
        {
            string line = lines[idx++];
            int spaces = CountLeadingSpaces(line);
            string body = line.Substring(spaces);
            TapFrame top = stack[stack.Count - 1];

            if (top.InYaml)
            {
                int yamlIndent = top.Depth * 4 + 2;
                if (spaces < yamlIndent) return false;
                if (spaces == yamlIndent)
                {
                    if (string.Equals(body, "...", StringComparison.Ordinal))
                    {
                        top.InYaml = false;
                        if (string.Equals(top.CurType, "test", StringComparison.Ordinal))
                        {
                            if (top.PendingOk) leafPass++;
                            else leafFail++;
                        }
                        else if (string.Equals(top.CurType, "suite", StringComparison.Ordinal))
                        {
                            suiteCount++;
                        }
                        else
                        {
                            return false;
                        }
                        top.CurType = null;
                        continue;
                    }
                    if (string.Equals(body, "type: 'test'", StringComparison.Ordinal) ||
                        string.Equals(body, "type: \"test\"", StringComparison.Ordinal) ||
                        string.Equals(body, "type: test", StringComparison.Ordinal))
                    {
                        if (top.CurType != null) return false;
                        top.CurType = "test";
                    }
                    else if (string.Equals(body, "type: 'suite'", StringComparison.Ordinal) ||
                             string.Equals(body, "type: \"suite\"", StringComparison.Ordinal) ||
                             string.Equals(body, "type: suite", StringComparison.Ordinal))
                    {
                        if (top.CurType != null) return false;
                        top.CurType = "suite";
                    }
                }
                continue;
            }

            if (top.ExpectYaml)
            {
                if (spaces == top.Depth * 4 + 2 && string.Equals(body, "---", StringComparison.Ordinal))
                {
                    top.ExpectYaml = false;
                    top.InYaml = true;
                    continue;
                }
                return false;
            }

            if (spaces % 4 != 0) return false;
            int depth = spaces / 4;

            if (depth == stack.Count)
            {
                if (!body.StartsWith("# Subtest: ", StringComparison.Ordinal)) return false;
                var child = new TapFrame { Depth = depth };
                stack.Add(child);
                continue;
            }

            if (depth != stack.Count - 1) return false;

            if (body.StartsWith("# Subtest: ", StringComparison.Ordinal))
            {
                continue;
            }

            Match om = Regex.Match(body, @"^(ok|not ok) ([1-9][0-9]*) - (.*)$");
            if (om.Success)
            {
                int itemNum;
                if (!int.TryParse(om.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out itemNum)) return false;
                if (itemNum != top.NextIndex) return false;
                string title = om.Groups[3].Value;
                if (Regex.IsMatch(title, @"\s#\s*(?:SKIP|TODO)\b", RegexOptions.IgnoreCase)) return false;
                top.NextIndex++;
                top.PendingOk = string.Equals(om.Groups[1].Value, "ok", StringComparison.Ordinal);
                top.ExpectYaml = true;
                continue;
            }

            Match pm = Regex.Match(body, @"^1\.\.([1-9][0-9]*)$");
            if (pm.Success)
            {
                int planCount;
                if (!int.TryParse(pm.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out planCount)) return false;
                if (planCount != top.NextIndex - 1) return false;
                if (depth == 0)
                {
                    topDone = true;
                }
                else
                {
                    stack.RemoveAt(stack.Count - 1);
                }
                continue;
            }

            return false;
        }

        if (!topDone || stack.Count != 1) return false;
        if (lineCount - idx != 8) return false;

        int sumTests, sumSuites, sumPass, sumFail;
        if (!TryMatchCountLine(lines[idx], "# tests ", out sumTests)) return false;
        if (!TryMatchCountLine(lines[idx + 1], "# suites ", out sumSuites)) return false;
        if (!TryMatchCountLine(lines[idx + 2], "# pass ", out sumPass)) return false;
        if (!TryMatchCountLine(lines[idx + 3], "# fail ", out sumFail)) return false;
        if (!string.Equals(lines[idx + 4], "# cancelled 0", StringComparison.Ordinal)) return false;
        if (!string.Equals(lines[idx + 5], "# skipped 0", StringComparison.Ordinal)) return false;
        if (!string.Equals(lines[idx + 6], "# todo 0", StringComparison.Ordinal)) return false;
        if (!Regex.IsMatch(lines[idx + 7], @"^# duration_ms [0-9]+(?:\.[0-9]+)?$")) return false;

        if (sumTests < 1 || sumTests > TestMaxCount) return false;
        if (sumTests != sumPass + sumFail) return false;
        if (sumPass != leafPass || sumFail != leafFail || sumSuites != suiteCount) return false;

        if (exitCode == 0 && (sumFail != 0 || sumPass < 1)) return false;
        if (exitCode == 1 && sumFail < 1) return false;

        passed = sumPass;
        failed = sumFail;
        return true;
    }

    private static bool TryMatchCountLine(string line, string prefix, out int value)
    {
        value = 0;
        if (!line.StartsWith(prefix, StringComparison.Ordinal)) return false;
        string num = line.Substring(prefix.Length);
        if (!Regex.IsMatch(num, @"^(?:0|[1-9][0-9]*)$")) return false;
        return int.TryParse(num, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static int CountLeadingSpaces(string s)
    {
        int i = 0;
        while (i < s.Length && s[i] == ' ') i++;
        return i;
    }

    // Strict RFC 8259 JSON validator specialized for { "entry": string, "modules": [ { "path": string, "source": string } ] }.
    // Rejects BOM, invalid UTF-8, duplicate keys, extra keys, trailing commas, comments, lone surrogates, and non-string values.
    private static bool ValidateProjectPayloadJson(byte[] bytes)
    {
        string text;
        try { text = new UTF8Encoding(false, true).GetString(bytes); }
        catch { return false; }

        if (text.Length == 0 || text[0] == '\uFEFF') return false;

        int pos = 0;
        SkipWs(text, ref pos);
        if (!Consume(text, ref pos, '{')) return false;

        string entry = null;
        bool sawEntry = false;
        bool sawModules = false;
        var seenPaths = new List<string>();
        bool exactEntryMatch = false;

        SkipWs(text, ref pos);
        if (Peek(text, pos) == '}') return false;

        while (true)
        {
            SkipWs(text, ref pos);
            string key;
            if (!ReadJsonString(text, ref pos, out key)) return false;
            SkipWs(text, ref pos);
            if (!Consume(text, ref pos, ':')) return false;
            SkipWs(text, ref pos);

            if (string.Equals(key, "entry", StringComparison.Ordinal))
            {
                if (sawEntry) return false;
                if (!ReadJsonString(text, ref pos, out entry)) return false;
                if (!IsSafeModuleRelPath(entry)) return false;
                sawEntry = true;
            }
            else if (string.Equals(key, "modules", StringComparison.Ordinal))
            {
                if (sawModules) return false;
                if (!ReadModulesArray(text, ref pos, seenPaths)) return false;
                sawModules = true;
            }
            else
            {
                return false;
            }

            SkipWs(text, ref pos);
            if (Consume(text, ref pos, '}')) break;
            if (!Consume(text, ref pos, ',')) return false;
            SkipWs(text, ref pos);
            if (Peek(text, pos) == '}') return false;
        }

        SkipWs(text, ref pos);
        if (pos != text.Length || !sawEntry || !sawModules) return false;

        for (int i = 0; i < seenPaths.Count; i++)
        {
            if (string.Equals(seenPaths[i], entry, StringComparison.Ordinal)) exactEntryMatch = true;
        }
        return exactEntryMatch;
    }

    private static bool ReadModulesArray(string text, ref int pos, List<string> seenPaths)
    {
        if (!Consume(text, ref pos, '[')) return false;
        SkipWs(text, ref pos);
        if (Peek(text, pos) == ']') return false;

        while (true)
        {
            if (seenPaths.Count >= TestMaxModules) return false;
            SkipWs(text, ref pos);
            if (!Consume(text, ref pos, '{')) return false;

            string modPath = null;
            string modSrc = null;
            bool sawPath = false;
            bool sawSrc = false;

            while (true)
            {
                SkipWs(text, ref pos);
                string key;
                if (!ReadJsonString(text, ref pos, out key)) return false;
                SkipWs(text, ref pos);
                if (!Consume(text, ref pos, ':')) return false;
                SkipWs(text, ref pos);

                if (string.Equals(key, "path", StringComparison.Ordinal))
                {
                    if (sawPath) return false;
                    if (!ReadJsonString(text, ref pos, out modPath)) return false;
                    if (!IsSafeModuleRelPath(modPath)) return false;
                    sawPath = true;
                }
                else if (string.Equals(key, "source", StringComparison.Ordinal))
                {
                    if (sawSrc) return false;
                    if (!ReadJsonString(text, ref pos, out modSrc)) return false;
                    if (Encoding.UTF8.GetByteCount(modSrc) > TestMaxModuleBytes) return false;
                    sawSrc = true;
                }
                else
                {
                    return false;
                }

                SkipWs(text, ref pos);
                if (Consume(text, ref pos, '}')) break;
                if (!Consume(text, ref pos, ',')) return false;
                SkipWs(text, ref pos);
                if (Peek(text, pos) == '}') return false;
            }

            if (!sawPath || !sawSrc) return false;
            for (int i = 0; i < seenPaths.Count; i++)
            {
                if (string.Equals(seenPaths[i], modPath, StringComparison.OrdinalIgnoreCase)) return false;
            }
            seenPaths.Add(modPath);

            SkipWs(text, ref pos);
            if (Consume(text, ref pos, ']')) break;
            if (!Consume(text, ref pos, ',')) return false;
            SkipWs(text, ref pos);
            if (Peek(text, pos) == ']') return false;
        }
        return seenPaths.Count >= 1;
    }

    private static bool IsSafeModuleRelPath(string p)
    {
        if (string.IsNullOrEmpty(p) || p.Length > TestMaxPathLen) return false;
        if (!SafeModulePathRe.IsMatch(p)) return false;
        if (p.StartsWith("/", StringComparison.Ordinal) || p.EndsWith("/", StringComparison.Ordinal)) return false;
        if (p.Contains("//") || p.Contains("..")) return false;
        if (!p.EndsWith(".mjs", StringComparison.Ordinal) && !p.EndsWith(".cjs", StringComparison.Ordinal)) return false;

        string[] segs = p.Split('/');
        for (int i = 0; i < segs.Length; i++)
        {
            string seg = segs[i];
            if (seg.Length == 0 || seg.StartsWith(".", StringComparison.Ordinal) || seg.EndsWith(".", StringComparison.Ordinal)) return false;
            int dot = seg.IndexOf('.');
            string baseName = (dot >= 0 ? seg.Substring(0, dot) : seg).ToUpperInvariant();
            for (int j = 0; j < ReservedDevices.Length; j++)
            {
                if (string.Equals(baseName, ReservedDevices[j], StringComparison.Ordinal)) return false;
            }
        }
        return true;
    }

    private static bool ReadJsonString(string s, ref int pos, out string value)
    {
        value = null;
        if (!Consume(s, ref pos, '"')) return false;
        var sb = new StringBuilder();
        while (pos < s.Length)
        {
            char c = s[pos++];
            if (c == '"') { value = sb.ToString(); return true; }
            if (c < 0x20) return false;
            if (c == '\\')
            {
                if (pos >= s.Length) return false;
                char esc = s[pos++];
                switch (esc)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        int codeUnit;
                        if (!ReadHex4(s, ref pos, out codeUnit)) return false;
                        if (codeUnit >= 0xD800 && codeUnit <= 0xDBFF)
                        {
                            if (pos + 6 > s.Length || s[pos] != '\\' || s[pos + 1] != 'u') return false;
                            pos += 2;
                            int low;
                            if (!ReadHex4(s, ref pos, out low) || low < 0xDC00 || low > 0xDFFF) return false;
                            sb.Append((char)codeUnit);
                            sb.Append((char)low);
                        }
                        else if (codeUnit >= 0xDC00 && codeUnit <= 0xDFFF)
                        {
                            return false;
                        }
                        else
                        {
                            sb.Append((char)codeUnit);
                        }
                        break;
                    default:
                        return false;
                }
            }
            else
            {
                if (char.IsHighSurrogate(c))
                {
                    if (pos >= s.Length || !char.IsLowSurrogate(s[pos])) return false;
                    sb.Append(c);
                    sb.Append(s[pos++]);
                }
                else if (char.IsLowSurrogate(c))
                {
                    return false;
                }
                else
                {
                    sb.Append(c);
                }
            }
        }
        return false;
    }

    private static bool ReadHex4(string s, ref int pos, out int value)
    {
        value = 0;
        if (pos + 4 > s.Length) return false;
        for (int i = 0; i < 4; i++)
        {
            char c = s[pos++];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return false;
            value = (value << 4) | d;
        }
        return true;
    }

    private static void SkipWs(string s, ref int pos)
    {
        while (pos < s.Length)
        {
            char c = s[pos];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }

    private static char Peek(string s, int pos) { return pos < s.Length ? s[pos] : '\0'; }
    private static bool Consume(string s, ref int pos, char expected) { if (pos < s.Length && s[pos] == expected) { pos++; return true; } return false; }
}
#endif
