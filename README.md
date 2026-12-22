# DNS Blocklist Analyzer

A simple C++ command-line tool that reads DNS traffic logs, checks domains against a blocklist, ranks the most suspicious ones, and lets you quickly add flagged domains to a blocklist file.

> **Note:** This project is a proof of concept built with the C++ standard library—no external dependencies required.

## Background

Originally built as a university coursework project and updated for public release as an ongoing personal project. The first version used raw pointers and the Rule of Three (saved under the `v1-rule-of-three` tag), and I later refactored it to use `std::unique_ptr` and C++14 as I learned more about modern C++.

## What It Does

- Loads a DNS blocklist and a traffic log (and re-prompts if a file path isn't found)
- Groups duplicate domains together, counts how often each shows up, and keeps the latest timestamp
- Sorts domains into simple threat categories and ranks them from highest risk to lowest
- Lets you review results in the terminal and choose to **append** a domain to a blocklist, **skip** it, or **quit**

## How Domains Are Sorted

- **Blocked:** Already on your blocklist (score `0`).
- **Critical / Tracker:** Domain contains tracking-related keywords (`telemetry`, `metrics`, `analytics`, `tracker`, `tracking`, `beacon`, `pixel`, `adservice`, `doubleclick`, or `crashlytics`). Higher-risk keywords and very long domains push the score up—anything reaching `2500` is labeled `CRITICAL`, and the rest are `TRACKER`.
- **Unknown:** Not a known tracker keyword, but shows up more than `50` times, is longer than `45` characters, or contains `.xyz`, `.top`, or `.tk`.
- **Safe:** Everything else, ranked simply by how many times it appeared.

## Input Formats

### Blocklist (`.txt`)

One domain per line. Blank lines and lines starting with `#` are ignored.

```text
# Example blocklist
ads.example.com
tracker.example.net
```

You can grab a real list from [HaGeZi's DNS Blocklists](https://github.com/hagezi/dns-blocklists) (use a **domains-only** version, since this tool matches exact lines).

### Traffic Log (`.txt` / `.log`)

The analyzer **auto-detects** the log format from the file contents. Currently supported formats:

#### 1. Raspberry Pi OS — Pi-hole / `dnsmasq` (`pihole.log`)

Supports both classic syslog timestamps (Pi-hole v5 / Debian `dnsmasq`) and ISO-style timestamps (Pi-hole v6 / `pihole-FTL`):

```text
Nov 23 14:00:04 dnsmasq[1234]: query[A] example.com from 192.168.1.50
Dec  1 08:05:12 raspberrypi dnsmasq[567]: query[AAAA] analytics.example.net from 192.168.1.50
2026-01-15 10:23:45.123 pihole-FTL[890]: query[HTTPS] telemetry.example.com from 127.0.0.1
```

Only `query[...]` lines are counted (lines such as `forwarded`, `reply`, `cached`, and `gravity blocked` are skipped to avoid double-counting). Domains are lowercased and any trailing `.` is stripped before matching against the blocklist and tracker keywords.

#### 2. Pipe-Delimited Log

Each line needs two `|` separators with **single spaces around them**, putting the timestamp first and the domain last:

```text
<timestamp> | <field> | <domain>
```

Example:

```text
2026-01-15 10:23:45 | QUERY | telemetry.example.com
2026-01-15 10:24:02 | QUERY | example.org
```

Lines that don't match the detected format are skipped.

## Build & Run

Requires CMake (3.16 or newer) and a C++14 compiler.

```bash
# Configure and build (creates a build/ directory)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Run unit tests
ctest --test-dir build --output-on-failure

# Run
./build/dns-analyzer
```

### Using the Menu

```text
--- DNS Blocklist Analyzer ---
What would you like to do today:
1) View Telemetry Threats
2) View Unknown Threats
3) View Blocked Threats
4) View Safe Requests
5) Quit the Program
```

1. Pick a category (`1`–`4`), or `5` to exit right away.
2. Enter the path to your blocklist file, then your traffic log file.
3. Enter how many entries you want to look through.
4. For Telemetry, Unknown, and Safe entries, press `A` to append a domain to a blocklist file, `S` to skip it, or `Q` to quit the review. (Blocked is view-only.)

## Project Structure

```text
.
├── src/
│   ├── main.cpp                   # Menu and program flow
│   ├── logParser.h / .cpp         # Auto-detected log parsers (Pipe-delimited, Pi-hole / dnsmasq)
│   ├── trafficManager.h / .cpp    # File loading, aggregation, sorting, and interactive review
│   ├── networkRequest.h / .cpp    # Base class for DNS requests
│   ├── standardRequest.h / .cpp   # Scoring for normal and unknown domains
│   └── telemetryRequest.h / .cpp  # Scoring for tracker and telemetry domains
├── tests/
│   └── logParser_test.cpp         # Unit tests for log parsers and format auto-detection
└── README.md
```
