# Forum Log Collector

A small Windows tool for people who get malware-removal help in a forum. It guides the user through
three scanners, then collects the log files into one folder and one ZIP file.

**What it does**

- Opens the download pages in the browser. The user downloads each tool; nothing is downloaded automatically.
- Shows the SHA-256 checksum and asks before it starts any tool with administrator rights.
- Farbar Service Scanner only: ticks the scan options and clicks "Scan".
- Collects `FRST.txt`, `Addition.txt`, `FSS.txt`, `SecurityCheck.txt` and, if used, the AdwCleaner logs.

**What it does not do**

- It does not remove, repair or quarantine anything itself. AdwCleaner (optional) can do that; the user starts it and decides.
- It does not disable or bypass SmartScreen, Smart App Control or antivirus software.
- It does not upload anything. The user attaches the logs to the forum post.
- It does not contain the third-party tools. This project is not affiliated with their authors.

**How to use it**

1. Download the ZIP from **Releases**, extract all of it and start `Forum Log Collector.exe`.
2. Get the three tools with the **Download** buttons. The program finds them in the Downloads folder or on the desktop.
3. **Start** the tools one after another. The window tells you what to do for each one.
4. Click **Collect logs (ZIP)** and attach the files to your forum post.

AdwCleaner is optional and only meant for cases where a helper asks for it.

**Requirements:** Windows 10 or 11, .NET Framework 4.8.

**Privacy:** This program will not transfer any information to other networked systems unless specifically
requested by the user. Download and VirusTotal buttons open the web browser; the VirusTotal link contains only
the checksum of the file. The logs can contain user names and installed programs, so share them only with helpers you trust.

**Uninstall:** Delete the program folder. The tools may leave their own folders:
`C:\FRST`, `C:\SecurityCheck` and `C:\AdwCleaner`.

**Build:** `dotnet build src/ForumLogCollector.csproj -c Release`

## Code signing policy

See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## License

[MIT](LICENSE)
