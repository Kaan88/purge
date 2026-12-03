using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

// One owned fixture image for SCM and for the different Restart Manager application types.
internal sealed class CloseLockersFixture : ServiceBase
{
    private readonly string target;
    private readonly string log;
    private readonly int stopDelay;
    private FileStream held;

    private CloseLockersFixture(string[] args)
    {
        ServiceName = args[1];
        target = args[2];
        log = args[3];
        stopDelay = Int32.Parse(args[4]);
    }

    private static void Write(string log, string state)
    {
        var process = Process.GetCurrentProcess();
        File.AppendAllText(log, String.Format("{0:o} pid={1} session={2} {3}\r\n",
            DateTime.UtcNow, process.Id, process.SessionId, state));
    }

    private static FileStream Hold(string path)
    {
        // Allow read sharing for the executor's identity checks while withholding delete sharing.
        return File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
    }

    protected override void OnStart(string[] args)
    {
        held = Hold(target);
        Write(log, "SERVICE_START");
    }

    protected override void OnStop()
    {
        Write(log, "SERVICE_STOP_ENTER");
        if (stopDelay > 0)
        {
            RequestAdditionalTime(stopDelay + 5000);
            Thread.Sleep(stopDelay);
        }
        held.Dispose();
        Write(log, "SERVICE_STOP_RETURN");
    }

    [DllImport("kernel32.dll")]
    private static extern bool AllocConsole();

    [STAThread]
    private static void Main(string[] args)
    {
        if (args[0] == "service")
        {
            Run(new CloseLockersFixture(args));
            return;
        }
        if (args[0] == "batch")
        {
            string ready = args[2];
            for (int i = 0; i < Int32.Parse(args[3]); i++)
            {
                string trace = Path.Combine(Path.GetDirectoryName(ready), "holder-" + i + ".trace");
                var holder = Process.Start(new ProcessStartInfo(Application.ExecutablePath,
                    String.Format("windowless \"{0}\" \"{1}\"", args[1], trace)) { UseShellExecute = false });
                var wait = Stopwatch.StartNew();
                while (!File.Exists(trace) && !holder.HasExited && wait.ElapsedMilliseconds < 4000)
                    Thread.Sleep(20);
                if (!File.Exists(trace) || holder.HasExited)
                    throw new InvalidOperationException("Holder did not acquire target: " + i);
                File.AppendAllText(ready, "READY-HOLDER " + holder.Id + Environment.NewLine);
            }
            return;
        }

        string mode = args[0];
        string log = args[2];
        using (Hold(args[1]))
        {
            if (mode == "console") AllocConsole();
            if (mode == "console" || mode == "windowless")
            {
                Write(log, "READY " + mode);
                Thread.Sleep(Timeout.Infinite);
                return;
            }

            using (var window = new Form { Text = "Purge VM fixture " + mode })
            {
                window.FormClosing += delegate { Write(log, "FORM_CLOSING"); };
                window.Shown += delegate
                {
                    window.BeginInvoke(new Action(delegate
                    {
                        Write(log, "READY " + mode);
                        if (mode == "hung") Thread.Sleep(Timeout.Infinite);
                        if (mode == "save")
                        {
                            using (var save = new SaveFileDialog { FileName = "Unsaved test document.txt" })
                            {
                                save.ShowDialog(window);
                            }
                            Write(log, "SAVE_DIALOG_RETURN");
                        }
                    }));
                };
                Application.Run(window);
            }
        }
    }
}
