# AgentTesla: from sample to tested detections

End-to-end analysis of one AgentTesla sample: static analysis, reverse engineering and a detonation in an isolated lab, turned into indicators, a MITRE ATT&CK mapping, and YARA and Sigma rules tested against malicious and benign data.

> **No malware is stored in this repository.** Samples are referenced by SHA-256 only and can be obtained from [MalwareBazaar](https://bazaar.abuse.ch/) for research use. Domains are defanged. Attacker credentials recovered during analysis are redacted.

**Team:** Kuriak Tom Jacob (23BCI0095) · Shrihari V (23BCI0083) · Kalyani Manoj (23BCI0081) · Arya Kiran Parge (23BCI0076)

---

## Contents

1. [Summary](#1-summary)
2. [The sample](#2-the-sample)
3. [Lab setup](#3-lab-setup)
4. [Static analysis and reverse engineering](#4-static-analysis-and-reverse-engineering)
5. [Dynamic analysis](#5-dynamic-analysis)
6. [Static vs dynamic: what was confirmed](#6-static-vs-dynamic-what-was-confirmed)
7. [Indicators of compromise](#7-indicators-of-compromise)
8. [MITRE ATT&CK mapping](#8-mitre-attck-mapping)
9. [Detections](#9-detections)
10. [Limitations](#10-limitations)
11. [Next steps](#11-next-steps)
12. [Repository layout](#12-repository-layout)
13. [Safety and ethics](#13-safety-and-ethics)

---

## 1. Summary

- **What it is:** a .NET build of AgentTesla, a commodity credential stealer, disguised as a Python 3.11.3 installer.
- **What it does:** within about 7 seconds of launch it checks its public IP, reads saved browser passwords, probes 28 browser, mail and vault locations, and logs in to an attacker FTP server to exfiltrate them.
- **What it doesn't do (in this build):** keylogging, screen capture and persistence are present in the code but switched off in its configuration. Nothing survives a reboot.
- **New finding from detonation:** the sample tries to edit the hosts file but builds the wrong path (`C:\drivers\etc\hosts`), so the write fails every time.
- **Antivirus:** Microsoft Defender flagged it as `Trojan:MSIL/AgentTesla.CCHS!MTB`, but only **after** the FTP session had finished, and left the threat marked *Active*.
- **Detections:** five Sigma rules written from the observed behaviour; every rule fired on every run it could be tested against, with no false positives on the benign data available.

## 2. The sample

| Field | Value |
|---|---|
| Name in this project | Sample 1 (main) |
| SHA-256 | `fd0d23011657d0185f6e4fb5fe57eb7894c9fc606b9ae5fc6b977efcb2ef1eeb` |
| Size | 245,760 bytes |
| Type | PE32 .NET assembly |
| Disguise | Python 3.11.3 setup program |
| Family | AgentTesla (static analysis, Defender signature and public sandbox report agree) |
| Source | MalwareBazaar |

Three further samples were collected for the scale-up stage and are not covered in depth here: a near-variant of Sample 1 (`8c99f17e…`), a SmartAssembly-packed build that exfiltrates over SMTP (`e76c5c79…`), and a sample with tampered CLR metadata that breaks capa and ILSpy (`1f8604584b…`).

## 3. Lab setup

Read-only work and detonation were split across two machines, and samples were never copied between them: each machine downloaded its own copy by hash.

| Machine | Role | Tools |
|---|---|---|
| MacBook Air (Apple Silicon), Kali ARM VM under UTM | Static analysis, reverse engineering, rule writing | `sha256sum`, Detect It Easy, FLOSS, capa, `ilspycmd`, YARA |
| HP laptop (Ryzen 7 5800U, 16 GB), VirtualBox | Detonation | Windows 11 VM, REMnux VM, Procmon, Sysmon, INetSim, tcpdump |

### Detonation network

```
  VirtualBox internal network "labnet"  (10.10.10.0/24)    host laptop is NOT on this network
 ┌────────────────────────────────┐        ┌──────────────────────────────────────┐
 │ Windows 11 VM   10.10.10.2      │ ─────▶ │ REMnux VM   10.10.10.1                │
 │ runs the sample                 │  all   │ INetSim: fake DNS, HTTP/S, FTP, SMTP  │
 │ Procmon + Sysmon                │  DNS + │ tcpdump: full packet capture          │
 │ gateway and DNS = 10.10.10.1    │ traffic│                                       │
 └────────────────────────────────┘        └──────────────────────────────────────┘
```

INetSim answers every DNS query with its own address and impersonates common services, so the malware behaves as if it were online while every connection is logged and nothing leaves the lab.

### Isolation checks before execution

| Check from the Windows VM | Needed | Result |
|---|---|---|
| `ping 8.8.8.8` | No route to the internet | 4 of 4 lost (100% loss) |
| `nslookup google.com` | Answered by the lab DNS | `10.10.10.1` (`www.inetsim.org`) |
| `ping 10.10.10.1` | REMnux reachable | Replies received |

The sample stayed in its password-protected zip until all three checks passed. The VM went online once, briefly, to install 7-Zip (Windows Explorer cannot extract password-protected zips); the sample was still zipped, and the checks were repeated before execution.

## 4. Static analysis and reverse engineering

The sample was decompiled with ILSpy. Identifiers are obfuscated and control flow is flattened, but strings are stored in plain text, which made the configuration recoverable.

**Execution flow reconstructed from the code**

1. Accept any TLS certificate
2. Kill other running instances of itself
3. Collect hardware ID, user name and public IP
4. Anti-analysis checks: debugger, `ip-api.com` hosting check, sleep-skip detection, AV/sandbox DLLs, WMI virtual-machine queries, GPU check
5. Edit the hosts file (empty list in this build)
6. Steal credentials and contacts
7. Upload the results over FTP

**Configuration extracted from the code**

| Feature | Setting |
|---|---|
| Keylogger, screen logger, clipboard logger | Off |
| Startup persistence | Off (install path `%APPDATA%\eXCXES\eXCXES.exe` defined but unused) |
| Contacts theft, cookie theft, IP grab | On |
| Exfiltration | FTP only; no SMTP, Telegram or Discord code |

**Credential targets:** 40+ browsers, about 14 mail clients, FTP clients, VPN and VNC clients, the Windows Credential Vault, Discord and others.

**Weaknesses in the malware**

- The GPU anti-VM check only fires if both VMware and VirtualBox are detected at once, so it can never trigger (likely an author bug).
- `Application.Exit()` is called before a message loop exists, so it may not actually stop execution.

**YARA:** rule `AgentTesla_Stealer_v1` matched Samples 1 and 4 (11 of 11 strings each). See [`rules/yara/`](rules/yara/).

## 5. Dynamic analysis

### Procedure

Every run followed the same steps:

1. Revert the Windows VM to a clean snapshot with tools installed.
2. Start Procmon, Sysmon, INetSim and tcpdump.
3. Extract and run the sample; let it work for about 5 minutes.
4. Collect the Procmon CSV, Sysmon log, INetSim log and report.
5. Copy only log files out through a temporary shared folder, remove the folder, and revert the VM.

Procmon recorded **5,966,453 events**. A Python filter ([`tools/procmon_filter.py`](tools/procmon_filter.py)) kept only the sample's processes and dropped routine noise, leaving **1,516 events**.

### The Defender alert

Windows 11 re-enabled real-time protection on its own between setup and the first run. Defender raised:

```
Microsoft Defender Antivirus found Trojan:MSIL/AgentTesla.CCHS!MTB
Severity: Severe   Status: Active
"This program is dangerous and executes commands from an attacker."
Affected: C:\Sample\fd0d2301…eeb.exe, process PID 9288, 23:56 (VM clock)
```

This gave independent confirmation of the family (MSIL = .NET, labelled AgentTesla by Microsoft). Lining the alert up with Procmon showed the first run had already finished its FTP login before the alert time. The file was then allowed and its folder excluded so later runs could be observed in full.

### Executions captured

Times are the Windows VM's clock. The two VMs' clocks were about 4 hours apart, so runs were matched across Procmon and INetSim by their FTP source ports (51826, 50229, 55460), which appear identically in both logs.

| Run | PID | Started | Ended | Observed |
|---|---|---|---|---|
| 1 | 9288 | 23:55:51 | 23:56:07, exit code −1 | IP check, password reads, FTP login; Defender alert |
| 2 | 1112 | 23:56:07 | 00:04:24, exit code 1 | IP check, password reads, FTP login |
| 3 | 744 | 00:17:13 | still running when capture ended | IP check, password reads, FTP login |

Run 1 exits with code −1 just 0.3 seconds after run 2 starts. A killed .NET process exits with −1, which is consistent with the "kill other instances" routine found in the code.

### Network behaviour (INetSim)

The same sequence appeared on every run:

```
DNS   ip-api[.]com
HTTP  GET /line/?fields=hosting
DNS   ftp[.]piovau[.]com
FTP   USER [redacted]@piovau[.]com
FTP   PASS [redacted]
FTP   disconnect
```

- The `?fields=hosting` query asks whether the machine's IP belongs to a hosting provider, a common sandbox check.
- No SMTP, Telegram, Discord or HTTP upload traffic was seen, confirming FTP as the only exfiltration channel.
- Windows' own background traffic (`msftconnecttest.com`, Edge, Bing, MSN, OneDrive) was identified and excluded.
- Each FTP session logged in and disconnected; INetSim recorded no file upload.

### Host behaviour (Procmon)

**Credential theft.** The sample read Edge's saved-password database (`Login Data`, 51,200 bytes) and probed 28 credential locations, including Chrome, Brave, Opera, Yandex, Vivaldi, 360Chrome, Firefox, SeaMonkey, IceCat, Thunderbird, Outlook 2003–2016 profile keys, Foxmail, Opera Mail (`wand.dat`) and the Windows Vault (`vaultcli.dll`).

**Hosts-file bug.** On every run the sample opened `C:\drivers\etc\hosts` for writing. The real file is at `C:\Windows\System32\drivers\etc\hosts`, so Windows returned `PATH NOT FOUND`.

**No persistence.** No Run key, Startup entry, scheduled task, self-copy or child process was created.

### Timeline of run 1

| Time from launch | Event |
|---|---|
| +0.0 s | Process starts from `C:\Sample` |
| +4.9 s | IP check to `ip-api[.]com` |
| +5.1 s | Hosts-file write fails; reads Edge saved passwords |
| +7.1 s | FTP login to `ftp[.]piovau[.]com`; session closed at +7.2 s |
| ≥ +8.5 s | Defender alert (logged at 23:56) |
| +16.2 s | Exits with code −1 as run 2 starts |

The whole theft takes about 7 seconds, before Defender reacted. That is the practical case for behaviour-based detection.

## 6. Static vs dynamic: what was confirmed

| Static hypothesis | Dynamic evidence | Verdict |
|---|---|---|
| Exfiltration over FTP only | FTP login to `ftp[.]piovau[.]com` on all 3 runs; no other channel | **Confirmed** |
| IP reconnaissance | `ip-api[.]com/line/?fields=hosting` before each FTP session | **Confirmed** |
| Credential theft | Read Edge `Login Data`; probed 28 browser, mail and vault paths | **Confirmed** |
| Persistence disabled | No Run key, Startup entry, task or self-copy | **Confirmed** |
| .NET AgentTesla | Defender: `Trojan:MSIL/AgentTesla.CCHS!MTB` | **Confirmed** |
| Kills other instances | Run 1 exits −1 0.3 s after run 2 starts | Consistent |
| Hosts-file editing | Writes to `C:\drivers\etc\hosts`: `PATH NOT FOUND` | Attempted, fails (new finding) |

## 7. Indicators of compromise

Also available as [`iocs/iocs.csv`](iocs/iocs.csv).

| Type | Value | Notes |
|---|---|---|
| SHA-256 | `fd0d23011657d0185f6e4fb5fe57eb7894c9fc606b9ae5fc6b977efcb2ef1eeb` | Sample 1 |
| Domain | `ftp[.]piovau[.]com` | FTP exfiltration server |
| Account | `[redacted]@piovau[.]com` | Hard-coded FTP login (credentials withheld) |
| URL | `hxxp://ip-api[.]com/line/?fields=hosting` | IP and hosting check; legitimate service abused |
| Detection | `Trojan:MSIL/AgentTesla.CCHS!MTB` | Microsoft Defender |
| File path | `C:\drivers\etc\hosts` | Malformed hosts path written by the sample |

## 8. MITRE ATT&CK mapping

Only behaviour observed in our own logs is mapped. Techniques present in the code but disabled in this build (keylogging, screen capture, persistence) are deliberately excluded.

| Technique | Name | Observed as |
|---|---|---|
| T1555.003 | Credentials from Web Browsers | Reads Edge `Login Data` and other browser stores |
| T1555.004 | Windows Credential Manager | Loads `vaultcli.dll` to enumerate the Windows Vault |
| T1012 | Query Registry | Queries Outlook and Foxmail profile keys |
| T1016 | System Network Configuration Discovery | Checks its external IP via `ip-api.com` |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Logs in to an FTP server to upload stolen data |

## 9. Detections

### Sigma

Five rules in [`rules/sigma/`](rules/sigma/), written from the observed behaviour. All pass `sigma check` (sigma-cli 4.0.0) and convert to Splunk SPL.

| Rule | Telemetry | True positives | False positives |
|---|---|---|---|
| Outbound FTP from an unusual process | Sysmon 3 | 3 of 3 runs | 0 of 353 network events |
| Public IP lookup by a non-browser | Sysmon 22 | 1 of 1 query* | 0 of 28 DNS events |
| Vault DLL loaded outside system paths | Sysmon 7 | 3 of 3 runs | Not yet tested |
| Browser/mail password store read by a non-browser | EDR file access or Security 4663 | 3 of 3 runs | Not yet tested |
| `piovau.com` resolved (IOC rule) | Sysmon 22 | 1 of 1 query* | 0 of 28 DNS events |

\* DNS events reconstructed from the INetSim log and attributed to the sample's PID through Procmon.

**How they were tested.** True positives come from replaying the Procmon and INetSim captures, mapped to Sigma log categories (TCP connects → `network_connection`, DLL opens → `image_load`, other file opens → `file_access`). Benign data is 436 Sysmon events from the same VM during normal background activity.

**Why behaviour rules.** Four of the five rules describe what the malware does, so they still apply if the attacker repacks the file or moves the server. The IOC rule is the opposite: precise, but useless once the domain changes.

### YARA

`AgentTesla_Stealer_v1` matched Samples 1 and 4 (11 of 11 strings each). Precision testing against Samples 2–3 and a clean Windows file set is pending.

## 10. Limitations

- **Sysmon data from the runs was lost.** The Sysmon log was cleared after the successful runs, so host evidence comes from Procmon only and the Sigma true positives are a replay rather than native Sysmon events.
- **No exfiltrated data captured.** INetSim recorded FTP logins but no upload, and the VM held no real saved passwords, so the format of the stolen data was not observed.
- **Small benign set.** About 25 minutes of one idle VM, with no DLL-load or file-read events; false-positive rates for two Sigma rules are untested.
- **One sample.** Results are from Sample 1 only.
- **Defender exclusion.** Defender had to be excluded to observe full behaviour, so the antivirus timing reflects the first run only.

## 11. Next steps

1. Re-run Sample 1 with Sysmon left intact and image-load logging enabled.
2. Seed fake browser credentials so the sample has something to upload, and capture the exfiltration file.
3. Run the Sigma harness on the full Procmon capture and on benign admin activity (installers, PowerShell, updates).
4. Compare the rules with SigmaHQ and YARA-Forge community rules on the same data.
5. Detonate Samples 2–4 and refine the rules across variants.

## 12. Repository layout

```
.
├── README.md              this write-up
├── iocs/
│   └── iocs.csv           indicators (defanged, credentials redacted)
├── rules/
│   ├── sigma/             5 Sigma rules
│   └── yara/              AgentTesla_Stealer_v1
├── tools/
│   ├── procmon_filter.py  shrinks a Procmon CSV to the sample's activity
│   └── sigma_test.py      replays Sigma rules against Procmon/Sysmon data
└── evidence/              filtered logs, INetSim report, screenshots
```

## 13. Safety and ethics

- Samples were obtained from a public research repository and handled only inside isolated virtual machines.
- The detonation network had no route to the host or the internet, verified before every run.
- No sample was uploaded to VirusTotal or any other service; public reports were looked up by hash only.
- No malware binaries are published here. Recovered attacker credentials are withheld; domains and URLs are defanged.
- This work is defensive: its outputs are detections and indicators.
