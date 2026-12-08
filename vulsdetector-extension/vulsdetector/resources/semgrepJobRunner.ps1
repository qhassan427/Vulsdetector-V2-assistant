param([string]$InteractivePayload = '')
$ErrorActionPreference = 'Stop'
$jobHandle = [IntPtr]::Zero
$process = $null

$nativeCode = @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

public static class VulsDetectorSemgrepJob
{
    [StructLayout(LayoutKind.Sequential)]
    public struct BasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ExtendedLimitInformation
    {
        public BasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr jobAttributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int informationClass,
        ref ExtendedLimitInformation information, uint informationLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);

    public static IntPtr CreateKillOnCloseJobForCurrentProcess()
    {
        // Null security attributes create a non-inheritable handle.
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) { throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObject failed"); }
        try
        {
            ExtendedLimitInformation limits = new ExtendedLimitInformation();
            limits.BasicLimitInformation.LimitFlags = 0x00002000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            uint size = (uint)Marshal.SizeOf(typeof(ExtendedLimitInformation));
            if (!SetInformationJobObject(job, 9, ref limits, size))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject failed");
            }
            if (!AssignProcessToJobObject(job, GetCurrentProcess()))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "AssignProcessToJobObject failed");
            }
            return job;
        }
        catch
        {
            CloseHandle(job);
            throw;
        }
    }

    public static string JoinWindowsArguments(string[] arguments)
    {
        StringBuilder commandLine = new StringBuilder();
        for (int index = 0; index < arguments.Length; index++)
        {
            if (index > 0) { commandLine.Append(' '); }
            string argument = arguments[index] ?? String.Empty;
            if (argument.Length > 0 && argument.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0)
            {
                commandLine.Append(argument);
                continue;
            }

            commandLine.Append('"');
            int backslashes = 0;
            foreach (char character in argument)
            {
                if (character == '\\') { backslashes++; continue; }
                if (character == '"')
                {
                    commandLine.Append('\\', backslashes * 2 + 1);
                    commandLine.Append('"');
                    backslashes = 0;
                    continue;
                }
                commandLine.Append('\\', backslashes);
                commandLine.Append(character);
                backslashes = 0;
            }
            commandLine.Append('\\', backslashes * 2);
            commandLine.Append('"');
        }
        return commandLine.ToString();
    }

    public static int RunSemgrep(string executable, string[] arguments, string workingDirectory, bool interactive)
    {
        ProcessStartInfo startInfo = new ProcessStartInfo();
        startInfo.FileName = executable;
        startInfo.Arguments = JoinWindowsArguments(arguments);
        startInfo.WorkingDirectory = workingDirectory;
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.RedirectStandardInput = interactive;

        using (Process process = new Process())
        {
            process.StartInfo = startInfo;
            if (!process.Start()) { throw new InvalidOperationException("Could not start Semgrep"); }

            // Copy raw bytes concurrently so Node can enforce maxBuffer while
            // preserving the scanner's JSON output exactly.
            Task stdoutCopy = process.StandardOutput.BaseStream.CopyToAsync(Console.OpenStandardOutput());
            Task stderrCopy = process.StandardError.BaseStream.CopyToAsync(Console.OpenStandardError());
            if (interactive)
            {
                Task.Run(() => {
                    try {
                        byte[] buffer = new byte[4096];
                        var input = Console.OpenStandardInput();
                        int count;
                        while ((count = input.Read(buffer, 0, buffer.Length)) > 0) {
                            process.StandardInput.BaseStream.Write(buffer, 0, count);
                            process.StandardInput.BaseStream.Flush();
                        }
                        process.StandardInput.Close();
                    }
                    catch { /* process exit closes the pipe; input copy is deliberately observed here */ }
                });
            }
            process.WaitForExit();
            Task.WaitAll(stdoutCopy, stderrCopy);
            return process.ExitCode;
        }
    }
}
'@

try {
    Add-Type -TypeDefinition $nativeCode
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $payloadBase64 = if ($InteractivePayload) { $InteractivePayload } else { [Console]::In.ReadToEnd().Trim() }
    if ([string]::IsNullOrWhiteSpace($payloadBase64)) { throw 'Missing Semgrep process payload' }
    $payloadJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payloadBase64))
    $payload = ConvertFrom-Json -InputObject $payloadJson
    if ([string]::IsNullOrWhiteSpace([string]$payload.executable)) { throw 'Missing Semgrep executable' }

    # This process joins the job before it can start Semgrep. All descendants
    # inherit job membership unless they explicitly request breakaway.
    $jobHandle = [VulsDetectorSemgrepJob]::CreateKillOnCloseJobForCurrentProcess()

    $exitCode = [VulsDetectorSemgrepJob]::RunSemgrep(
        [string]$payload.executable,
        [string[]]$payload.args,
        [string]$payload.cwd,
        [bool]$InteractivePayload
    )
}
catch {
    [Console]::Error.Write("VulsDetector Semgrep job runner failed: $($_.Exception.Message)`n")
    $exitCode = 125
}
finally {
    # Do not close this handle explicitly after self-assignment: closing the
    # final handle would terminate this wrapper before it returns exitCode.
    # Process exit closes it; KILL_ON_JOB_CLOSE then reaps surviving descendants.
}

exit $exitCode
