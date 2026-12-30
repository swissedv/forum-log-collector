// Guide window for AdwCleaner: drawing of the switches plus the steps; stays open next to AdwCleaner.
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace LogCollector
{
    class GuideForm : Form
    {
        const string Steps =
            "1. Confirm the Windows prompt with \"Yes\", accept the license, wait for the database update.\r\n" +
            "2. Open \"Settings\" on the left, tab \"Application\", and scroll to \"Basic Repair Actions\".\r\n" +
            "3. Set the switches as shown above:\r\n" +
            "    ON:   Delete IFEO keys, Delete tracing keys, Delete Prefetch files, Reset Proxy,\r\n" +
            "             Reset Chrome policies, Reset IE policies, Reset Winsock, Reset Hosts files*\r\n" +
            "    OFF:  Reset TCP/IP, Reset Windows Installer, Reset Firewall, Reset IPSec, Reset BITS\r\n" +
            "    * If all websites open normally, \"Reset Hosts files\" may stay off.\r\n" +
            "4. ONLY THEN open \"Dashboard\" on the left and start the scan.\r\n" +
            "5. Items found: uncheck anything listed as \"Preinstalled software\", save your work, then click \"Quarantine\". " +
            "The PC may restart.\r\n" +
            "6. Nothing found: click \"Basic Repair\". This runs the actions you switched on.\r\n" +
            "7. After the restart, open Forum Log Collector again and click \"Collect logs\".";

        public GuideForm()
        {
            Text = "Guide: AdwCleaner settings";
            Font = new Font("Segoe UI", 9);
            AutoScaleMode = AutoScaleMode.None;
            BackColor = Color.White;
            MinimumSize = new Size(480, 480);
            var area = Screen.PrimaryScreen.WorkingArea;
            StartPosition = FormStartPosition.Manual;
            Size = new Size(Math.Min(590, area.Width), Math.Min(760, area.Height));
            Location = new Point(area.Right - Width, area.Top);
            TopMost = true;

            var picture = new SwitchPanel { Dock = DockStyle.Fill };

            var text = new TextBox
            {
                Dock = DockStyle.Bottom, Height = 232, Multiline = true, ReadOnly = true, WordWrap = true,
                ScrollBars = ScrollBars.Vertical, BackColor = Color.White, Text = Steps, TabStop = false
            };
            var top = new CheckBox { Dock = DockStyle.Bottom, Height = 28, Text = "Always on top", Checked = true, Padding = new Padding(8, 0, 0, 0) };
            top.CheckedChanged += (s, e) => TopMost = top.Checked;

            Controls.Add(picture);   // first: fills the space above the text and the checkbox
            Controls.Add(text);
            Controls.Add(top);
        }
    }

    // Draws which AdwCleaner switches should be on or off (same order as in AdwCleaner)
    class SwitchPanel : Panel
    {
        static readonly string[] LeftNames = { "Delete IFEO keys", "Delete tracing keys", "Delete Prefetch files", "Reset Proxy", "Reset Chrome policies", "Reset TCP/IP", "Reset Windows Installer" };
        static readonly bool[] LeftOn = { true, true, true, true, true, false, false };
        static readonly string[] RightNames = { "Reset Firewall", "Reset IPSec", "Reset BITS", "Reset IE policies", "Reset Winsock", "Reset Hosts files *" };
        static readonly bool[] RightOn = { false, false, false, true, true, true };

        public SwitchPanel()
        {
            DoubleBuffered = true;
            ResizeRedraw = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using (var title = new Font("Segoe UI", 12, FontStyle.Bold))
                e.Graphics.DrawString("Settings > Application > Basic Repair Actions", title, Brushes.Black, 20, 12);
            float step = Math.Min(62, (Height - 56) / 7f);
            Column(e.Graphics, LeftNames, LeftOn, 24, step);
            Column(e.Graphics, RightNames, RightOn, Width / 2 + 10, step);
        }

        void Column(Graphics g, string[] names, bool[] on, float x, float step)
        {
            for (int i = 0; i < names.Length; i++)
            {
                float y = 48 + i * step;
                g.DrawString(names[i], Font, Brushes.Black, x, y);
                var box = new RectangleF(x + 3, y + 21, 40, 18);
                using (var path = new GraphicsPath())
                using (var fill = new SolidBrush(on[i] ? Color.SeaGreen : Color.White))
                using (var pen = new Pen(on[i] ? Color.SeaGreen : Color.Gray))
                {
                    path.AddArc(box.X, box.Y, 18, 18, 90, 180);
                    path.AddArc(box.Right - 18, box.Y, 18, 18, 270, 180);
                    path.CloseFigure();
                    g.FillPath(fill, path);
                    g.DrawPath(pen, path);
                }
                g.FillEllipse(on[i] ? Brushes.White : Brushes.Gray, on[i] ? box.Right - 15 : box.X + 3, box.Y + 3, 12, 12);
                g.DrawString(on[i] ? "ON" : "OFF", Font, on[i] ? Brushes.SeaGreen : Brushes.Gray, box.Right + 8, box.Y + 1);
            }
        }
    }
}
