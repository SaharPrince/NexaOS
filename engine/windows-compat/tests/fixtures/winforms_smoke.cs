using System;
using System.Drawing;
using System.Windows.Forms;

internal static class NexaOSWindowsFormsSmoke
{
    private const string SuccessMarker = "NEXAOS_WINFORMS_SMOKE_OK";
    private const string InputMarker = "NEXAOS_WINFORMS_BUTTON_INPUT";

    [STAThread]
    private static int Main()
    {
        bool passed = false;
        try
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            using (Form form = new Form())
            using (TextBox input = new TextBox())
            using (Button verify = new Button())
            using (Label result = new Label())
            using (Timer timer = new Timer())
            {
                form.Text = "NexaOS Windows Forms compatibility smoke";
                form.ClientSize = new Size(520, 160);
                form.StartPosition = FormStartPosition.CenterScreen;
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.MaximizeBox = false;
                form.MinimizeBox = false;
                form.ShowInTaskbar = true;

                input.Location = new Point(16, 16);
                input.Size = new Size(480, 24);
                input.Text = "";

                verify.Location = new Point(16, 54);
                verify.Size = new Size(190, 30);
                verify.Text = "Run control event check";

                result.Location = new Point(16, 100);
                result.Size = new Size(480, 24);
                result.Text = "Waiting for the form to become visible...";

                int clickCount = 0;
                verify.Click += delegate(object sender, EventArgs args)
                {
                    if (input.Text == InputMarker)
                    {
                        clickCount++;
                        result.Text = "Button event delivered";
                    }
                };

                form.Controls.Add(input);
                form.Controls.Add(verify);
                form.Controls.Add(result);

                timer.Interval = 250;
                timer.Tick += delegate(object sender, EventArgs args)
                {
                    timer.Stop();
                    if (!form.Visible || !form.IsHandleCreated ||
                        !input.Visible || !verify.Visible || !result.Visible)
                    {
                        form.Text = "NexaOS Windows Forms smoke failed";
                        form.Close();
                        return;
                    }

                    input.Text = InputMarker;
                    verify.PerformClick();
                    if (clickCount == 1 && result.Text == "Button event delivered")
                    {
                        passed = true;
                        result.Text = "PASS: WinForms controls and event dispatch";
                        form.Text = SuccessMarker;
                    }
                    else
                    {
                        form.Text = "NexaOS Windows Forms smoke failed";
                        form.Close();
                    }
                };

                form.Shown += delegate(object sender, EventArgs args)
                {
                    timer.Start();
                };

                Application.Run(form);
            }

            if (!passed)
            {
                Console.Error.WriteLine("Windows Forms visibility or button-event validation failed.");
                return 1;
            }

            Console.WriteLine(SuccessMarker);
            Console.Out.Flush();
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().FullName + ": " + error.Message);
            return 1;
        }
    }
}
