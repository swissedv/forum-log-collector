// Checks the options in the Farbar Service Scanner window and clicks "Scan".
// Controls are found by their label, never by screen coordinates.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace LogCollector
{
    static class FssAutomation
    {
        static readonly string[] Options =
        {
            "Internet Services", "Windows Firewall", "System Restore", "Security Center/Action Center",
            "Windows Update", "Windows Defender", "Other Services"
        };

        delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback, IntPtr lParam);
        [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumProc callback, IntPtr lParam);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr hWnd);
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr hWnd, StringBuilder text, int max);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, StringBuilder lParam, uint flags, uint timeout, out IntPtr result);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, uint flags, uint timeout, out IntPtr result);
        [DllImport("user32.dll")] static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        const uint WM_GETTEXT = 0x000D, BM_GETCHECK = 0x00F0, BM_CLICK = 0x00F5, SMTO_ABORTIFHUNG = 2;

        static string Text(IntPtr hWnd)
        {
            var text = new StringBuilder(256);
            IntPtr result;
            SendMessageTimeout(hWnd, WM_GETTEXT, (IntPtr)text.Capacity, text, SMTO_ABORTIFHUNG, 1000, out result);
            return text.ToString().Replace("&", "").Trim();
        }

        static bool Checked(IntPtr hWnd)
        {
            IntPtr result;
            return SendMessageTimeout(hWnd, BM_GETCHECK, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out result) != IntPtr.Zero
                && result == (IntPtr)1;
        }

        static List<KeyValuePair<string, IntPtr>> Buttons(IntPtr window)
        {
            var list = new List<KeyValuePair<string, IntPtr>>();
            EnumChildWindows(window, (h, l) =>
            {
                var name = new StringBuilder(64);
                GetClassName(h, name, name.Capacity);
                if (name.ToString() == "Button") list.Add(new KeyValuePair<string, IntPtr>(Text(h), h));
                return true;
            }, IntPtr.Zero);
            return list;
        }

        static IntPtr Find(List<KeyValuePair<string, IntPtr>> buttons, string label) =>
            buttons.Where(b => string.Equals(b.Key, label, StringComparison.OrdinalIgnoreCase)).Select(b => b.Value).FirstOrDefault();

        // Waits for the window, checks the options and starts the scan.
        // Returns null when done, otherwise the reason why the user has to continue by hand.
        public static string Run(int processId, Func<bool> running)
        {
            var end = DateTime.UtcNow.AddMinutes(2);
            var window = IntPtr.Zero;
            var buttons = new List<KeyValuePair<string, IntPtr>>();
            while (window == IntPtr.Zero)
            {
                if (!running()) return "FSS was closed.";
                if (DateTime.UtcNow > end) return "The FSS window with the options was not found.";
                Thread.Sleep(500);
                EnumWindows((h, l) =>
                {
                    uint pid;
                    GetWindowThreadProcessId(h, out pid);
                    if (pid != (uint)processId || !IsWindowVisible(h)) return true;
                    var found = Buttons(h);
                    if (Find(found, "Scan") == IntPtr.Zero) return true;
                    window = h; buttons = found;
                    return false;
                }, IntPtr.Zero);
            }
            Thread.Sleep(500);
            buttons = Buttons(window);

            var missing = Options.Where(o => Find(buttons, o) == IntPtr.Zero).ToArray();
            if (missing.Length > 0) return "Option not found: " + string.Join(", ", missing);

            SetForegroundWindow(window);
            foreach (var option in Options)
            {
                var box = Find(buttons, option);
                if (Checked(box)) continue;
                IntPtr result;
                SendMessageTimeout(box, BM_CLICK, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 2000, out result);
                Thread.Sleep(100);
            }
            // Verify first, then scan
            var open = Options.Where(o => !Checked(Find(buttons, o))).ToArray();
            if (open.Length > 0) return "Option could not be checked: " + string.Join(", ", open);

            var scan = Find(buttons, "Scan");
            if (!IsWindowEnabled(scan)) return "The \"Scan\" button is not enabled.";
            return PostMessage(scan, BM_CLICK, IntPtr.Zero, IntPtr.Zero) ? null : "\"Scan\" could not be clicked.";
        }
    }
}
