// Forum Log Collector 2.1
// Independent helper tool, not affiliated with the authors of the tools it starts.
// Nothing is downloaded, repaired or uploaded automatically.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

namespace LogCollector
{
    class Tool
    {
        public string Id, Name, Url, Pattern, Hint, Steps, RunAs, LogDir, LogPattern, Source;
        public string[] Logs = new string[0];
        public string[][] Mirrors = new string[0][];      // additional download links: { label, address }
        public bool Optional;           // only if needed, does not block the other tools
        public Process Process;
        public Label Status;
        public Button Start, Check;
        public bool VirusTotal;         // show a button for the VirusTotal report

        public string Dir => Path.Combine(Program.BaseDir, "Tools", Id);
        public string Marker => Path.Combine(Dir, "started.txt");

        public bool Started => File.Exists(Marker);
        public bool LogsComplete => LogPattern != null ? FindLogs().Count > 0 : FindLogs().Count == Logs.Length;

        public bool Running
        {
            get { try { return Process != null && !Process.HasExited; } catch { return false; } }
        }

        // The 32-bit version of FRST does not run on 64-bit Windows. The file itself is checked,
        // because the name says nothing once it was renamed to FRSTEnglish.exe.
        public bool WrongBitness(string path)
        {
            if (Id != "FRST" || !Environment.Is64BitOperatingSystem) return false;
            try
            {
                using (var reader = new BinaryReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)))
                {
                    reader.BaseStream.Position = 0x3C;
                    reader.BaseStream.Position = reader.ReadInt32() + 4;
                    return reader.ReadUInt16() == 0x014C;
                }
            }
            catch { return false; }
        }

        public string FindDownload(IEnumerable<string> dirs)
        {
            return dirs.Where(Directory.Exists).SelectMany(d => new DirectoryInfo(d).GetFiles())
                .Where(f => Regex.IsMatch(f.Name, Pattern, RegexOptions.IgnoreCase) && f.Length > 0 && !WrongBitness(f.FullName))
                .OrderByDescending(f => f.LastWriteTime).Select(f => f.FullName).FirstOrDefault();
        }

        // Checksum of the program itself; for a ZIP, that of the SecurityCheck.exe inside it
        public string ProgramHash()
        {
            if (!Source.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                using (var file = File.OpenRead(Source)) return Hash(file);
            using (var zip = ZipFile.OpenRead(Source))
            {
                var entry = zip.Entries.FirstOrDefault(e => Regex.IsMatch(e.Name, @"^SecurityCheck.*\.exe$", RegexOptions.IgnoreCase));
                if (entry == null) throw new Exception("No SecurityCheck.exe was found in the ZIP file.");
                using (var stream = entry.Open()) return Hash(stream);
            }
        }

        public static string Hash(Stream stream)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        // Copies or extracts the tool into its own empty folder; returns the path of the EXE
        public string Prepare()
        {
            if (Directory.Exists(Dir)) Directory.Delete(Dir, true);
            Directory.CreateDirectory(Dir);
            if (Source.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                ZipFile.ExtractToDirectory(Source, Dir);
                return Directory.GetFiles(Dir, "*.exe", SearchOption.AllDirectories)
                    .FirstOrDefault(f => Path.GetFileName(f).StartsWith("SecurityCheck", StringComparison.OrdinalIgnoreCase))
                    ?? throw new Exception("No SecurityCheck.exe was found in the ZIP file.");
            }
            var name = RunAs ?? Regex.Replace(Path.GetFileName(Source), @"\s*\(\d+\)(?=\.exe$)", "", RegexOptions.IgnoreCase);
            var target = Path.Combine(Dir, name);
            File.Copy(Source, target);
            return target;
        }

        // Only logs created after the last start; older reports are ignored
        public List<FileInfo> FindLogs()
        {
            if (!File.Exists(Marker)) return new List<FileInfo>();
            var since = File.GetLastWriteTime(Marker);
            var dir = LogDir ?? Dir;
            IEnumerable<FileInfo> files = LogPattern == null
                ? Logs.Select(l => new FileInfo(Path.Combine(dir, l)))
                : Directory.Exists(dir)
                    ? new DirectoryInfo(dir).GetFiles().Where(f => Regex.IsMatch(f.Name, LogPattern, RegexOptions.IgnoreCase)).OrderBy(f => f.LastWriteTime)
                    : Enumerable.Empty<FileInfo>();
            return files
                .Where(f => f.Exists && f.Length > 0 && f.LastWriteTime >= since).ToList();
        }
    }

    static class Program
    {
        public const string AppName = "Forum Log Collector";
        public static readonly string BaseDir = Application.StartupPath;

        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (BaseDir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("Please extract the whole ZIP file first, then start the program again.",
                    AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            // The Downloads folder and the desktop are searched
            var folders = args.Length > 0 ? args : new[] { DownloadDir(), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory) };
            if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                // Pass the folders on, in case a different account grants administrator rights
                try
                {
                    Process.Start(new ProcessStartInfo(Application.ExecutablePath, string.Join(" ", folders.Select(f => "\"" + f.TrimEnd('\\') + "\"")))
                        { Verb = "runas", UseShellExecute = true });
                }
                catch
                {
                    MessageBox.Show("The scan tools need administrator rights. Please start again and confirm the prompt.",
                        AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return;
            }
            Application.Run(new MainForm(folders));
        }

        static string DownloadDir()
        {
            try
            {
                var value = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                    "{374DE290-123F-4565-9164-39C4925E467B}", null) as string;
                if (!string.IsNullOrEmpty(value)) return Environment.ExpandEnvironmentVariables(value);
            }
            catch { }
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        }
    }

    class MainForm : Form
    {
        readonly string[] folders;
        readonly TextBox logBox;
        readonly Button collect;
        readonly Timer timer = new Timer { Interval = 2000 };

        readonly Tool[] tools =
        {
            new Tool {
                Id = "FRST", Name = "Farbar Recovery Scan Tool", Pattern = @"^FRST.*\.exe$",
                Url = "https://www.bleepingcomputer.com/download/farbar-recovery-scan-tool/",
                Logs = new[] { "FRST.txt", "Addition.txt" },
                RunAs = "FRSTEnglish.exe", VirusTotal = true,
                Hint = "Renamed to FRSTEnglish.exe automatically. Click \"Yes\", make sure \"Addition.txt\" is checked, then press \"Scan\". Do NOT click \"Fix\".",
                Steps = "What happens next:\n"
                    + "1. If SmartScreen blocks the file: \"More info\" > \"Run anyway\".\n"
                    + "2. Click \"Yes\" to accept the disclaimer when the tool runs for the first time.\n"
                    + "3. Make sure \"Addition.txt\" is checked.\n"
                    + "4. Press \"Scan\". Do NOT press \"Fix\".\n"
                    + "5. Wait until FRST.txt and Addition.txt have been created." },
            new Tool {
                Id = "FSS", Name = "Farbar Service Scanner", Pattern = @"^FSS.*\.exe$",
                Url = "https://www.bleepingcomputer.com/download/farbar-service-scanner/dl/62/",
                Logs = new[] { "FSS.txt" }, VirusTotal = true,
                Hint = "The options are set and the scan is started automatically. Just wait until the report FSS.txt is ready.",
                Steps = "What happens next:\n"
                    + "1. If SmartScreen blocks the file: \"More info\" > \"Run anyway\".\n"
                    + "2. These options are checked automatically: Internet Services, Windows Firewall, System Restore, "
                    + "Security Center/Action Center, Windows Update, Windows Defender, Other Services.\n"
                    + "3. Then \"Scan\" is clicked automatically. Please do not click anything in the FSS window meanwhile.\n"
                    + "4. Wait until FSS.txt has been created." },
            new Tool {
                Id = "SecurityCheck", Name = "SecurityCheck by glax24", Pattern = @"^SecurityCheck.*\.(zip|exe)$",
                Url = "https://tools.safezone.cc/glax24/SecurityCheck/SecurityCheck.zip",
                Logs = new[] { "SecurityCheck.txt" },
                LogDir = Environment.GetEnvironmentVariable("SystemDrive") + @"\SecurityCheck",
                VirusTotal = true,
                Hint = "Extracted and started as administrator automatically. Wait until SecurityCheck.txt opens, then close the text file.",
                Steps = "What happens next:\n"
                    + "1. If SmartScreen blocks the file: \"More info\" > \"Run anyway\".\n"
                    + "2. The ZIP is extracted and SecurityCheck.exe is started as administrator.\n"
                    + "3. Wait until the scan is finished and SecurityCheck.txt opens.\n"
                    + "4. Close the text file. \"Collect logs\" picks up the report from C:\\SecurityCheck automatically." },
            new Tool {
                Id = "AdwCleaner", Name = "AdwCleaner", Pattern = @"^adwcleaner.*\.exe$", Optional = true,
                Url = "https://www.bleepingcomputer.com/download/adwcleaner/dl/382/",
                LogDir = Environment.GetEnvironmentVariable("SystemDrive") + @"\AdwCleaner\Logs",
                LogPattern = @"^AdwCleaner\[[SC]\d+\]\.txt$",   // S = scan, C = clean
                Hint = "Special run that can help when scan tools are blocked. Save your work first: the PC may restart after the quarantine.",
                Steps = "What happens next:\n"
                    + "1. If SmartScreen blocks the file: \"More info\" > \"Run anyway\".\n"
                    + "2. A guide with a picture opens next to AdwCleaner. It lists all steps.\n"
                    + "3. Set the switches as shown first, THEN scan." }
        };

        public MainForm(string[] searchFolders)
        {
            folders = searchFolders;
            Text = Program.AppName;
            Font = new Font("Segoe UI", 9);
            AutoScaleMode = AutoScaleMode.None;
            ClientSize = new Size(760, 660);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            BackColor = Color.White;

            Put<Label>(this, Program.AppName, 16, 10, 720, 34).Font = new Font("Segoe UI", 16, FontStyle.Bold);
            Put<Label>(this, "Independent helper tool, not affiliated with the authors of these tools. Nothing is uploaded.", 19, 46, 720, 20).ForeColor = Color.DimGray;
            Put<Label>(this, "Download all three tools first, then start them one after another, and collect the logs at the end.", 19, 68, 720, 20);

            var bold = new Font("Segoe UI", 10, FontStyle.Bold);
            for (int i = 0; i < tools.Length; i++)
            {
                var tool = tools[i];
                var box = Put<Panel>(this, "", 16, 94 + i * 104, 728, 98);
                box.BorderStyle = BorderStyle.FixedSingle;
                Put<Label>(box, (tool.Optional ? "Optional: " : (i + 1) + ". ") + tool.Name, 10, 8, 330, 22).Font = bold;
                Put<Label>(box, tool.Hint, 11, 32, 700, 32).ForeColor = Color.DimGray;
                tool.Status = Put<Label>(box, "", 345, 9, 372, 20);
                tool.Status.TextAlign = ContentAlignment.MiddleRight;
                tool.Status.AutoEllipsis = true;
                Put<Button>(box, "Download", 10, 64, 130, 27).Click += (s, e) => Try(() => OpenDownload(tool, tool.Url));
                if (tool.VirusTotal)
                {
                    tool.Check = Put<Button>(box, "VirusTotal report", 434, 64, 134, 27);
                    tool.Check.Click += (s, e) => Try(() => OpenVirusTotal(tool));
                }
                for (int m = 0; m < tool.Mirrors.Length; m++)
                {
                    var mirror = tool.Mirrors[m];
                    Put<Button>(box, mirror[0], 434 + m * 142, 64, 134, 27).Click += (s, e) => Try(() => OpenDownload(tool, mirror[1]));
                }
                Put<Button>(box, "Choose file …", 148, 64, 130, 27).Click += (s, e) => Try(() => ChooseFile(tool));
                tool.Start = Put<Button>(box, "Start", 286, 64, 130, 27);
                tool.Start.Click += (s, e) => Try(() => StartTool(tool));
            }

            collect = Put<Button>(this, "Collect logs (ZIP)", 16, 516, 200, 36);
            collect.Font = bold;
            collect.Click += (s, e) => Try(Collect);
            Put<Button>(this, "Open folder", 224, 516, 130, 36).Click += (s, e) => Try(() => Explorer("\"" + Program.BaseDir + "\""));
            Put<Button>(this, "AdwCleaner guide", 362, 516, 170, 36).Click += (s, e) => Try(ShowGuide);
            logBox = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Location = new Point(16, 562), Size = new Size(728, 84) };
            Controls.Add(logBox);

            Write("Searching in: " + string.Join("  and  ", folders));
            RefreshRows();
            timer.Tick += (s, e) => { try { RefreshRows(); } catch { } };
            timer.Start();
        }

        static T Put<T>(Control parent, string text, int x, int y, int w, int h) where T : Control, new()
        {
            var c = new T { Text = text, Location = new Point(x, y), Size = new Size(w, h) };
            if (c is Label l) l.UseMnemonic = false;
            parent.Controls.Add(c);
            return c;
        }

        void Write(string text) => logBox.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + text + "\r\n");

        void Try(Action action)
        {
            try { action(); }
            catch (Exception ex) { Fail(ex.Message); }
        }

        void Fail(string text)
        {
            Write("ERROR: " + text);
            MessageBox.Show(this, text, Program.AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        bool Ask(string text, MessageBoxIcon icon) =>
            MessageBox.Show(this, text, Program.AppName, MessageBoxButtons.YesNo, icon) == DialogResult.Yes;

        static void Explorer(string arguments) =>
            Process.Start(new ProcessStartInfo("explorer.exe", arguments) { UseShellExecute = true });

        void OpenDownload(Tool tool, string url)
        {
            // Open through Explorer so the browser does not run with administrator rights
            Explorer("\"" + url + "\"");
            Write("Download page opened: " + tool.Name);
        }

        void OpenVirusTotal(Tool tool)
        {
            // Only the checksum is looked up, no file is uploaded
            Explorer("\"https://www.virustotal.com/gui/file/" + tool.ProgramHash().ToLowerInvariant() + "\"");
            Write("VirusTotal report opened: " + tool.Name);
        }

        void ChooseFile(Tool tool)
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Title = "Choose " + tool.Name;
                dialog.Filter = tool.Id == "SecurityCheck" ? "SecurityCheck (*.zip;*.exe)|*.zip;*.exe" : "Programs (*.exe)|*.exe";
                if (Directory.Exists(folders[0])) dialog.InitialDirectory = folders[0];
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (tool.WrongBitness(dialog.FileName))
                {
                    Fail("This is the 32-bit version. This Windows needs FRST64.exe.");
                    return;
                }
                tool.Source = dialog.FileName;
            }
            RefreshRows();
        }

        void StartTool(Tool tool)
        {
            if (tool.Running) { Fail(tool.Name + " is already running."); return; }
            var smartScreen = "If SmartScreen blocks the file: \"More info\" > \"Run anyway\".";
            var steps = tool.Steps ?? (smartScreen + "\n\n" + tool.Hint);
            string hash;
            using (var stream = File.OpenRead(tool.Source)) hash = Tool.Hash(stream);
            if (!Ask("Start this file with administrator rights?\n\n" + tool.Source
                + (tool.RunAs != null ? "\n(will be started as " + tool.RunAs + ")" : "")
                + "\n\nSHA-256:\n" + hash + "\n\n" + steps, MessageBoxIcon.Question)) return;
            try
            {
                var exe = tool.Prepare();
                File.WriteAllLines(tool.Marker, new[] { "File:     " + Path.GetFileName(tool.Source), "SHA-256:  " + hash }, Encoding.UTF8);
                tool.Process = Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(exe) });
                Write(tool.Name + " started.");
                if (tool.Id == "AdwCleaner") ShowGuide();
                if (tool.Id == "FSS" && tool.Process != null) AutomateFss(tool);
            }
            catch (Exception ex)
            {
                try { File.Delete(tool.Marker); } catch { }   // does not count as started
                // 4550-4560: blocked by Smart App Control / App Control for Business
                var win = ex as System.ComponentModel.Win32Exception;
                if (win != null && win.NativeErrorCode >= 4550 && win.NativeErrorCode <= 4560) BlockedByWindows(tool, win);
                else Fail(tool.Name + " could not be started:\n" + ex.Message);
            }
            RefreshRows();
        }

        GuideForm guide;

        void ShowGuide()
        {
            if (guide == null || guide.IsDisposed) guide = new GuideForm();
            guide.Show();
            if (guide.WindowState == FormWindowState.Minimized) guide.WindowState = FormWindowState.Normal;
            guide.BringToFront();
        }

        void BlockedByWindows(Tool tool, System.ComponentModel.Win32Exception ex)
        {
            Write("BLOCKED: " + tool.Name + " - " + ex.Message + " (error " + ex.NativeErrorCode + ")");
            if (Ask("Windows blocked " + tool.Name + ".\n\n" + ex.Message
                + "\n\nThis is not SmartScreen but application control (usually \"Smart App Control\" in Windows 11). "
                + "It has no \"Run anyway\" option.\n\n"
                + "1. First check whether the file is genuine: look at the VirusTotal report.\n"
                + "2. If in doubt, do not run it and ask your forum helper.\n"
                + "3. The setting is under: Windows Security > App & browser control > Smart App Control.\n\n"
                + "Open the VirusTotal report now?", MessageBoxIcon.Warning))
                Try(() => OpenVirusTotal(tool));
        }

        void AutomateFss(Tool tool)
        {
            var process = tool.Process;
            System.Threading.Tasks.Task.Run(() =>
            {
                string problem;
                try { problem = FssAutomation.Run(process.Id, () => !process.HasExited); }
                catch (Exception ex) { problem = ex.Message; }
                try
                {
                    BeginInvoke(new Action(() =>
                    {
                        if (problem == null) Write("FSS: all 7 options verified, \"Scan\" clicked. Please wait.");
                        else Fail("FSS could not be set up automatically:\n" + problem
                            + "\n\nPlease check all options in the FSS window yourself and click \"Scan\".");
                    }));
                }
                catch (InvalidOperationException) { }   // the window has been closed in the meantime
            });
        }

        void RefreshRows()
        {
            foreach (var tool in tools)
            {
                if (tool.Source != null && !File.Exists(tool.Source)) tool.Source = null;
                if (tool.Source == null) tool.Source = tool.FindDownload(folders);
            }
            bool allReady = tools.Where(t => !t.Optional).All(t => t.Source != null), anyLog = false;
            foreach (var tool in tools)
            {
                anyLog |= tool.FindLogs().Count > 0;
                string text; Color color;
                if (tool.LogsComplete) { text = "Log found"; color = Color.Green; }
                else if (tool.Running) { text = "Running …"; color = Color.DarkOrange; }
                else if (tool.Source != null) { text = "Ready: " + Path.GetFileName(tool.Source); color = Color.RoyalBlue; }
                else if (tool.Optional) { text = "Only if needed"; color = Color.DimGray; }
                else { text = "Not downloaded yet"; color = Color.Firebrick; }
                if (tool.Status.Text != text) { tool.Status.Text = text; tool.Status.ForeColor = color; }
                // Enable Start once all three required tools are downloaded; optional ones are independent
                if (tool.Check != null) tool.Check.Enabled = tool.Source != null;
                tool.Start.Enabled = tool.Optional ? tool.Source != null : allReady;
            }
            collect.Enabled = anyLog;
        }

        static string WindowsVersion()
        {
            const string key = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            return "Windows " + Registry.GetValue(key, "DisplayVersion", "") + ", Build " + Registry.GetValue(key, "CurrentBuildNumber", "?")
                + (Environment.Is64BitOperatingSystem ? ", 64-bit" : ", 32-bit");
        }

        void Collect()
        {
            var problems = new List<string>();
            foreach (var tool in tools)
            {
                if (tool.Optional && !tool.Started) continue;
                if (!tool.LogsComplete) problems.Add("- " + tool.Name + ": log missing");
                else if (tool.Running) problems.Add("- " + tool.Name + ": still open, the scan may not be finished");
            }
            if (problems.Count > 0 && !Ask("Please check:\n\n" + string.Join("\n", problems) + "\n\nCollect anyway?", MessageBoxIcon.Warning)) return;

            // Folder with the individual logs (to attach in the forum) and the same files as a ZIP
            var folder = Path.Combine(Program.BaseDir, "Logs_" + DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss"));
            var zip = folder + ".zip";
            Directory.CreateDirectory(folder);
            var summary = new List<string> {
                Program.AppName, "Created:  " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                "System:   " + WindowsVersion(), "" };
            foreach (var tool in tools)
            {
                summary.Add("== " + tool.Name + " ==");
                if (File.Exists(tool.Marker)) summary.AddRange(File.ReadAllLines(tool.Marker));
                var found = tool.FindLogs();
                if (tool.LogPattern != null)
                {
                    if (!tool.Started) summary.Add("Not run (optional)");
                    else if (found.Count == 0) summary.Add("MISSING  log");
                    foreach (var item in found)
                    {
                        item.CopyTo(Path.Combine(folder, item.Name));
                        summary.Add("OK       " + item.Name + " (" + item.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") + ")");
                    }
                }
                foreach (var log in tool.Logs)
                {
                    var item = found.FirstOrDefault(f => f.Name == log);
                    if (item == null) { summary.Add("MISSING  " + log); continue; }
                    item.CopyTo(Path.Combine(folder, log));
                    summary.Add("OK       " + log + " (" + item.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") + ")");
                }
                summary.Add("");
            }
            // Create the ZIP with only the logs first; the summary stays in the folder
            ZipFile.CreateFromDirectory(folder, zip);
            File.WriteAllLines(Path.Combine(folder, "Summary.txt"), summary, Encoding.UTF8);
            Write("Individual logs: " + folder);
            Write("ZIP created: " + zip);
            Explorer("/select,\"" + zip + "\"");
        }
    }
}
