# TrafficAnalyzer

TrafficAnalyzer is a local network traffic dashboard built with ASP.NET Core and libpcap. Capture traffic from a network interface or import a PCAP file, then inspect when traffic peaked, which protocols were present, and which pairs of IP addresses exchanged the most data.

The dashboard is plain HTML, CSS, and JavaScript served by the .NET application. SignalR delivers live counters once per second. SQLite stores reports so you can reopen, rename, annotate, or delete them later.

## Quick start with a sample capture

On Arch Linux, use the .NET 10 SDK, the ASP.NET Core 10 runtime, and libpcap. Run these commands from the repository root:

```bash
dotnet --list-sdks
dotnet --list-runtimes
dotnet run --project src/TrafficAnalyzer.Web --urls http://localhost:5285
```

Look for a 10.x SDK and a `Microsoft.AspNetCore.App 10.x` runtime. Open [the dashboard](http://localhost:5285), select **Reports → Import capture**, and choose [mixed.pcapng](tests/TrafficAnalyzer.Tests/Fixtures/mixed.pcapng). Offline imports run as your normal user and accept files up to **512 MiB**.

The sample produces **6 packets and 277 captured bytes**. The busiest pair is `192.0.2.1 ↔ 192.0.2.2`, with 2 packets and 108 bytes. The timeline shows three seconds in November 2023 because it uses timestamps recorded in the file.

## Live capture on Linux

Stop the foreground server with `Ctrl+C` so port 5285 is free. On a systemd host, start the capture-enabled backend from the repository root:

```bash
./scripts/run-live.sh
```

The launcher builds the project as your user and uses `sudo systemd-run` to start a transient service under the same account. The service receives `CAP_NET_RAW` to open a packet socket and listens at [127.0.0.1:5285](http://127.0.0.1:5285). If the dashboard reports `PermissionDenied` when activating an interface such as `wlan0`, check that this launcher started the instance you are using.

For a repeatable first capture:

1. Open **Live capture**, select `lo`, enter `icmp and host 127.0.0.1` as the capture filter, and click **Start capture**.
2. Run `ping -c 4 127.0.0.1` in another terminal. Watch the packet counter and traffic-rate chart.
3. Click **Stop and save**. The report includes the live PCAP. Open the report and choose **Inspect packets** to view the captured frames.

One live session can run at a time. Closing the browser leaves it running, and reopening the dashboard reconnects to it. If stopping or saving fails, retry from the dashboard while the backend is still running. The server keeps the pending report and staged PCAP for the retry.

Follow the service logs during capture:

```bash
sudo journalctl -u traffic-analyzer.service -b -f
```

The logs include interface setup failures, session IDs, saved packet and byte totals, imports, report edits, and deletions. After saving your session, stop the backend with `sudo systemctl stop traffic-analyzer.service`. When launched with `dotnet run`, logs go to the terminal.

## Reading a report

| Field | Meaning |
|---|---|
| Captured bytes | Sum of the frame bytes available to the analyzer. A truncated frame contributes its captured length. |
| Protocol breakdown | Each frame counts once under TCP, UDP, ICMP (including ICMPv6), or other. |
| Timeline | Packet and byte totals grouped by capture timestamp into one-second buckets. Seconds with no packets are omitted from the stored timeline. |
| Top conversations | Up to ten IP address pairs ranked by captured bytes. Both directions count toward the same pair. Frames without a usable IP pair still count toward the overall totals. |

**TCP/UDP services** lists the ten busiest bidirectional IP-and-port pairs by captured bytes, separately for TCP and UDP. For example, `192.168.1.20:445 · microsoft-ds` means the host's `/etc/services` lists that conventional name for the port and transport. Both endpoints keep their numeric ports, and a name alone cannot identify the application. Names are loaded once and saved with new reports. Unknown ports stay numeric. Frames without a complete transport header still count in the overall report. To obtain ports for an older report, reimport the original capture.

**Provider labels** appear next to addresses in both conversation tables. The backend matches addresses against the bundled AWS IPv4 and IPv6 ranges offline. The date shown is AWS’s snapshot publication time. A match identifies AWS infrastructure, including for an older report opened today. To update the snapshot, run `gzip -nc ip-ranges.json > src/TrafficAnalyzer.Web/Providers/aws-ip-ranges.json.gz` and rebuild.

Click **Resolve hostname** beside an IP in either conversation table to query the backend host’s system resolver. This works on existing reports with recorded IPs. The lookup time is shown alongside the answer. Results are temporary and are separate from DNS evidence in the capture. The backend caches successful names for ten minutes and missing names for one minute. Unmatched AWS ranges leave the endpoint unmarked.

**Observed DNS names** are capture-time evidence for the displayed IP pairs. The analyzer reads successful A and AAAA answers and follows CNAME chains within a response. It associates the queried name with subsequent traffic between the DNS client and the returned address, in either direction, while the effective TTL is valid. Multiple candidate names can appear for one address. Each row includes the answer time and the first matched packet time. Capture DNS and application traffic together. Plain DNS on UDP/53 and single complete DNS messages on TCP/53 are supported. Encrypted DNS, fragmented DNS messages and TCP stream reassembly are outside this decoder. Records are processed in capture-file order. The session bounds its DNS cache to 4,096 client/address pairs and eight active names per pair. Older reports need reimport to acquire DNS evidence.

Use **Edit** to change a report’s title or notes. The original interface or filename and the measurements stay attached to the report. **Delete** removes the saved report and its retained capture.

The default database is `src/TrafficAnalyzer.Web/data/traffic.db` when running from the source tree. Set `Analyzer__DatabasePath` to choose another location for a foreground run. Existing summary-only reports remain readable.

Open a saved report and choose **Inspect packets**. Select a packet from the list or enter its number to view its captured bytes and download the binary frame. Ethernet packets also show decoded headers and payload. For a summary-only report, **Import original capture** opens the original file as a new report with inspectable packets.

The app stores the PCAP for each saved live capture and the original file for each import beside the SQLite database. For `data/traffic.db` the directory is `data/traffic.db.captures/`. SQLite holds the report, capture file name, and size. Back up or move the database and its capture directory together.

## Suspicious activity

After a live capture stops or a PCAP is imported, open **Reports → Suspicious activity** in the report detail. Two rules count distinct destinations of initial TCP SYN packets (SYN set, ACK/RST/FIN clear) within fixed UTC calendar minutes:

- **Many hosts on one port** flags a source contacting at least 12 distinct IPs on the same destination port.
- **Many ports on one host** flags a source contacting at least 12 different destination ports on one target.

Repeated SYNs to the same destination do not inflate the distinct count. Counts at 64 display as 64+. The report lists up to 20 matching windows with their source, destination, count and UTC minute. Each rule tracks up to 65,536 groups per capture and marks partial coverage if the limit is reached. Minute boundaries can split a burst. Approved inventory checks, mail relays and distributed web services can produce findings; investigate the host role and matching time window. A quiet result only describes these two TCP rules. Older reports require reimport to evaluate the original packet sequence.

### Samples for offline import

The two header-only PCAP excerpts come from Stratosphere Laboratory’s [CTU-13 dataset](https://www.stratosphereips.org/datasets-ctu13). Each preserves original timestamps and wire lengths for IPv4 initial SYN packets from one selected minute. Application payloads are omitted. The control is the existing synthetic mixed-protocol fixture. All three files are in `tests/TrafficAnalyzer.Tests/Fixtures/`.

| File | Expected result |
|---|---|
| `ctu13-donbot-syn-headers.pcap` | 147.32.84.165 contacted 40 distinct destinations on TCP/25 during 2011-08-16 09:58 UTC. |
| `ctu13-sogou-syn-headers.pcap` | 147.32.84.165 contacted 13 distinct destinations on TCP/80 during 2011-08-16 11:56 UTC. |
| `mixed.pcapng` | No matching windows. |

Original packet captures: [Donbot, scenario 6](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/botnet-capture-20110816-donbot.pcap) and [Sogou, scenario 7](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-48/botnet-capture-20110816-sogou.pcap). The scenario pages provide ground truth and bidirectional flow labels. Dataset citation: S. García, M. Grill, J. Stiborek and A. Zunino, “An empirical comparison of botnet detection methods,” Computers & Security, 2014, DOI 10.1016/j.cose.2014.05.011.

## Packet dissector

In **Packet dissector**, choose **Open capture file** to import a PCAP or PCAPNG and open its packet list.
To inspect a single Ethernet frame, paste its hexadecimal bytes and select **Dissect frame**. The dashboard
shows the available Ethernet, IPv4 or IPv6, and TCP headers with captured payload in hexadecimal and,
when valid, UTF-8 text.

## HTTP API

| Method | Path | Action |
|---|---|---|
| GET | `/api/hostnames?address=IP` | Resolve one IP on demand and return its hostname (nullable) and lookup time |
| GET | `/health` | Check backend availability |
| GET | `/api/interfaces` | List capture interfaces |
| POST | `/api/captures` | Start a session with an `interfaceName` and optional `filter` |
| GET | `/api/captures/status` | Read the lifecycle state and session ID |
| GET | `/api/captures/current` | Read current counters, or receive HTTP 204 when inactive |
| POST | `/api/captures/{id}/stop` | Stop and save a session, or retry using the same ID |
| POST | `/api/captures/import?name=FILE` | Import raw PCAP or PCAPNG bytes and return a saved report |
| POST | `/api/packets/dissect` | Inspect one raw Ethernet frame up to 128 KiB |
| GET | `/api/reports?offset=0&limit=50` | Page through report summaries |
| GET | `/api/reports/{id}` | Read a report with its analysis |
| GET | `/api/reports/{id}/packets?offset=0&limit=25` | Page through a retained capture in file order |
| GET | `/api/reports/{id}/packets/{number}` | Read a 1-based packet with captured bytes and Ethernet dissection when available |
| PATCH | `/api/reports/{id}` | Update `title`, `notes`, or both |
| DELETE | `/api/reports/{id}` | Delete a saved report and its capture |

The SignalR hub at `/hubs/traffic` emits `snapshot` events during live capture. To exercise the HTTP API independently of the dashboard, import the same fixture with curl:

```bash
curl -fsS --data-binary @tests/TrafficAnalyzer.Tests/Fixtures/mixed.pcapng \
  'http://localhost:5285/api/captures/import?name=mixed.pcapng' | jq
```

## Development and tests

| Project | Responsibility |
|---|---|
| `src/TrafficAnalyzer.Core` | Session counters, protocol totals, timeline buckets, and conversation ranking |
| `src/TrafficAnalyzer.Pcap` | Live capture and offline file reading through SharpPcap, with a shared frame decoder |
| `src/TrafficAnalyzer.Storage` | EF Core SQLite persistence and database schema upgrades |
| `src/TrafficAnalyzer.Web` | HTTP API, capture lifecycle, SignalR feed, and dashboard assets in `wwwroot/` |
| `tests/TrafficAnalyzer.Tests` | Session, API, storage, import, and live integration tests |

Call `FrameDecoder.Dissect(frameBytes)` in `TrafficAnalyzer.Pcap` to inspect a single Ethernet frame.
The result includes the available Ethernet, IPv4 or IPv6, and TCP headers. It includes captured
TCP payload bytes and exposes `PayloadText` when those bytes are valid UTF-8. The dissector
reports truncated or malformed input and inspects one frame at a time.

Run the regular suite from the repository root:

```bash
dotnet test TrafficAnalyzer.slnx
```

The live loopback test is opt-in. Start the capture-enabled service, leave it idle, and run the following in a second terminal. The test uses `ping`, subscribes to SignalR, and saves a report in the running backend’s database.

```bash
ANALYZER_TEST_URL=http://127.0.0.1:5285 \
  dotnet test TrafficAnalyzer.slnx --filter 'FullyQualifiedName~LiveCaptureTests'
```
