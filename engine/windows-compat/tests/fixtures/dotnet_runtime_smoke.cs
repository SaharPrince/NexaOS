using System;
using System.IO;
using System.Threading;
using Microsoft.Win32;

internal static class NexaOSDotNetSmoke
{
    private static int Main()
    {
        string marker = "NEXAOS_DOTNET_FRAMEWORK_OK";
        string temporary = Path.Combine(
            Path.GetTempPath(),
            "nexaos-dotnet-" + Guid.NewGuid().ToString("N")
        );
        string filePath = Path.Combine(temporary, "runtime-test.txt");
        const string registryPath = @"Software\NexaOS\CompatibilitySmokeDotNet";
        ManualResetEvent completed = new ManualResetEvent(false);
        int workerValue = 0;

        try
        {
            Directory.CreateDirectory(temporary);
            File.WriteAllText(filePath, marker);
            if (File.ReadAllText(filePath) != marker)
                throw new InvalidOperationException("Managed file I/O round-trip failed.");

            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(registryPath))
            {
                if (key == null)
                    throw new InvalidOperationException("HKCU test key could not be created.");
                key.SetValue("RuntimeMarker", marker, RegistryValueKind.String);
                if ((string)key.GetValue("RuntimeMarker", "") != marker)
                    throw new InvalidOperationException("Managed registry round-trip failed.");
            }

            Thread worker = new Thread(delegate()
            {
                workerValue = 23;
                completed.Set();
            });
            worker.IsBackground = true;
            worker.Start();
            if (!completed.WaitOne(5000) || !worker.Join(5000) || workerValue != 23)
                throw new InvalidOperationException("Managed thread synchronization failed.");

            Registry.CurrentUser.DeleteSubKeyTree(registryPath, false);
            File.Delete(filePath);
            Directory.Delete(temporary);
            completed.Close();

            Console.WriteLine(marker);
            Console.WriteLine("CLR version: " + Environment.Version.ToString());
            Console.Out.Flush();
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().FullName + ": " + error.Message);
            try { Registry.CurrentUser.DeleteSubKeyTree(registryPath, false); }
            catch { }
            try
            {
                if (File.Exists(filePath)) File.Delete(filePath);
                if (Directory.Exists(temporary)) Directory.Delete(temporary, true);
            }
            catch { }
            completed.Close();
            return 1;
        }
    }
}
