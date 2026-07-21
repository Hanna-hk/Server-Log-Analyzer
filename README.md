# Server Log Analyzer

A desktop application for parsing, analyzing, and visualizing server access logs, turns raw `.log` files into actionable statistics and interactive charts.

---

## Why This Project Matters

Web servers generate enormous volumes of access logs every day. Hidden inside those logs is critical intelligence: which endpoints are under attack, which IP addresses are hammering your server, what share of your traffic is bots, and when your peak load hours are.

Most teams either ignore these logs entirely or rely on expensive third-party monitoring services. This project bridges that gap - it gives a **free, self-hosted, offline-capable tool** to extract that intelligence themselves.

The analyzer can help you:

- **Detect intrusion attempts** - IPs with an abnormally high error rate (configurable threshold) are flagged as potential path scanners.
- **Understand traffic patterns** - per-hour traffic graphs reveal peak load windows so you can plan infrastructure scaling.
- **Audit bot traffic** - bot requests are identified by User-Agent patterns and broken out as a percentage of total traffic, helping distinguish real users from crawlers.
- **Investigate errors at scale** - the top error-generating paths surface immediately, so you can fix broken routes or block malicious probing.
- **Work with large log files efficiently** - parsed entries are cached to disk via pickle so repeated analysis runs skip expensive re-parsing.
---

## Features

| Feature | Description                                                                                                |
|---|------------------------------------------------------------------------------------------------------------|
| Log parsing | Extracts IP, timestamp, HTTP method, path, status code, response size, and User-Agent via regex            |
| Host enrichment | Joins log entries with a CSV host-mapping file to resolve hostnames and aliases                            |
| Statistics engine | 20+ metrics including traffic per hour, error rates, bot percentages, top paths, suspicious IPs            |
| Caching | Parsed entries saved as pickle; stats saved as JSON - subsequent runs load from cache instantly            |
| Visualization | Interactive matplotlib dashboard: HTTP method pie chart, hourly traffic line graph, request-type bar chart |
| GUI | Tkinter two-screen app (main + dashboard) with background processing thread to keep the UI responsive      |
| Logging | Timestamped `.log` files written to a `logs/` directory for every run                                      |
| Security detection | Flags IPs where error rate exceeds a configurable threshold (default 60%) as potential scanners            |

---

## Requirements

- Python 3.10+
- `matplotlib`
- `tkinter` (included in standard Python on Windows/macOS; on Linux: `sudo apt install python3-tk`)

Install dependencies:

```bash
pip install matplotlib
```

---

## Input File Formats

### Log file (`.log`)

Standard Combined Log :

```
192.168.1.1 - - [10/Oct/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0 ..."
```

### Host mapping file (`.csv`)

```csv
client,hostname,alias_list,address_list
192.168.1.1,host.example.com,alias1,10.0.0.1
```

---

## Usage

```bash
python gui_app.py
```

1. **Select files** - choose your `.log` file and `.csv` host-mapping file using the browse buttons.
2. **Transform Data** - click to parse, enrich, and compute statistics. A cat animation plays while processing runs in the background.
3. **View Dashboard** - once processing completes, navigate to the dashboard and click **Show Interactive Charts** to open the matplotlib visualization window.
4. **Delete Stats** - clears the cached `statistics.json` to force a full re-computation on the next run.

> If a `statistics.json` cache already exists from a previous run, the app loads it directly and skips re-parsing - useful for large log files.

---

## Statistics Generated

The JSON report (`stats/statistics.json`) includes:

- Total number of requests
- Requests broken down by HTTP method (GET, POST, etc.)
- Mean requests per hour
- Total traffic in KB and average request size
- Traffic volume per hour + peak traffic hour
- Top N most active IP addresses
- IPs with N or more requests
- Mean requests per IP
- Top N most visited paths
- Total error count and error percentage
- Top N error-generating paths
- Total bot count and bot percentage
- Known host and alias counts
- **Suspicious IPs** - those whose error rate meets or exceeds the detection threshold

---

## Architecture Notes

- **`LogEntry`** uses `@dataclass(slots=True)` to minimize per-object memory overhead - relevant when millions of entries are held in memory.
- **`@cache_result`** memoizes expensive `Statistics` methods so values computed once (e.g. `totalNumberOfRequests`) are not recomputed when called by dependent methods.
- **`@timer`** logs execution time for key operations to the application log file.

---

## Author
Hanna Krechyk - s32740