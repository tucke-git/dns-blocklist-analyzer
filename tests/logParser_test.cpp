#include "logParser.h"
#include <iostream>
#include <sstream>
#include <string>

namespace
{
int failures = 0;

void check(bool condition, const std::string &message)
{
    if (!condition)
    {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void testPipeDelimitedParser()
{
    PipeDelimitedParser parser;
    ParsedEntry entry;

    const std::string valid = "2026-01-15 10:23:45 | QUERY | telemetry.example.com";
    check(parser.canDetect(valid), "PipeDelimited canDetect valid line");
    check(parser.parseLine(valid, entry), "PipeDelimited parseLine valid line");
    check(entry.timestamp == "2026-01-15 10:23:45", "PipeDelimited timestamp");
    check(entry.domain == "telemetry.example.com", "PipeDelimited domain");

    // CRLF stripped before parsing
    std::string crlf = "2026-01-15 10:24:02 | REQUEST | example.org\r";
    stripTrailingCR(crlf);
    check(parser.parseLine(crlf, entry), "PipeDelimited CRLF line");
    check(entry.domain == "example.org", "PipeDelimited CRLF domain");

    // Preserve exact case behavior for pipe-delimited format
    check(parser.parseLine("2026-01-15 10:24:02 | REQUEST | Example.ORG", entry), "PipeDelimited mixed case");
    check(entry.domain == "Example.ORG", "PipeDelimited preserves case");

    // Malformed lines
    check(!parser.parseLine("2026-01-15 10:23:45|QUERY|example.com", entry), "PipeDelimited missing spaces");
    check(!parser.parseLine("2026-01-15 10:23:45 | QUERY | ", entry), "PipeDelimited empty domain");
    check(!parser.parseLine("2026-01-15 10:23:45 | only-one-pipe", entry), "PipeDelimited single pipe");
    check(!parser.canDetect("Nov 23 14:00:04 dnsmasq[1234]: query[A] example.com from 192.168.1.1"),
          "PipeDelimited rejects Pi-hole line");
}

void testPiHoleClassicSyslog()
{
    PiHoleLogParser parser;
    ParsedEntry entry;

    const std::string qA = "Nov 23 14:00:04 dnsmasq[1234]: query[A] example.com from 192.168.1.50";
    check(parser.canDetect(qA), "PiHole classic canDetect query[A]");
    check(parser.parseLine(qA, entry), "PiHole classic parseLine query[A]");
    check(entry.timestamp == "Nov 23 14:00:04", "PiHole classic timestamp");
    check(entry.domain == "example.com", "PiHole classic domain");

    // Single-digit day with double space + optional hostname + query[AAAA]
    const std::string qAAAA =
        "Dec  1 08:05:12 raspberrypi dnsmasq[567]: query[AAAA] analytics.example.net from 192.168.1.50";
    check(parser.parseLine(qAAAA, entry), "PiHole single-digit day with hostname");
    check(entry.timestamp == "Dec  1 08:05:12", "PiHole single-digit day timestamp");
    check(entry.domain == "analytics.example.net", "PiHole single-digit day domain");

    // No PID in process token
    const std::string noPid = "Nov 23 14:00:04 dnsmasq: query[HTTPS] apple.com from fe80::1";
    check(parser.parseLine(noPid, entry), "PiHole dnsmasq without PID");
    check(entry.domain == "apple.com", "PiHole dnsmasq without PID domain");

    // pihole-FTL process token
    const std::string ftl = "Nov 23 14:00:05 pihole-FTL[890]: query[type=65] tracker.example.org from 127.0.0.1";
    check(parser.parseLine(ftl, entry), "PiHole pihole-FTL query[type=65]");
    check(entry.domain == "tracker.example.org", "PiHole pihole-FTL domain");
}

void testPiHoleV6IsoTimestamps()
{
    PiHoleLogParser parser;
    ParsedEntry entry;

    const std::string isoFrac = "2026-01-15 10:23:45.123 dnsmasq[1234]: query[A] example.com from 192.168.1.50";
    check(parser.canDetect(isoFrac), "PiHole v6 ISO space+frac canDetect");
    check(parser.parseLine(isoFrac, entry), "PiHole v6 ISO space+frac parseLine");
    check(entry.timestamp == "2026-01-15 10:23:45.123", "PiHole v6 ISO space+frac timestamp");
    check(entry.domain == "example.com", "PiHole v6 ISO space+frac domain");

    const std::string isoTz =
        "2026-01-15T10:23:45+00:00 pihole-FTL[890]: query[A] telemetry.example.com from 127.0.0.1";
    check(parser.parseLine(isoTz, entry), "PiHole v6 ISO T+offset");
    check(entry.timestamp == "2026-01-15T10:23:45+00:00", "PiHole v6 ISO T+offset timestamp");
    check(entry.domain == "telemetry.example.com", "PiHole v6 ISO T+offset domain");

    const std::string isoZ = "2026-01-15T10:23:45.654321Z dnsmasq[42]: query[AAAA] metrics.example.net from ::1";
    check(parser.parseLine(isoZ, entry), "PiHole v6 ISO T+frac+Z");
    check(entry.timestamp == "2026-01-15T10:23:45.654321Z", "PiHole v6 ISO T+frac+Z timestamp");
    check(entry.domain == "metrics.example.net", "PiHole v6 ISO T+frac+Z domain");

    const std::string isoPlain =
        "2026-01-15 10:23:45 dnsmasq[42]: query[PTR] 1.1.168.192.in-addr.arpa from 192.168.1.2";
    check(parser.parseLine(isoPlain, entry), "PiHole v6 ISO plain");
    check(entry.timestamp == "2026-01-15 10:23:45", "PiHole v6 ISO plain timestamp");
}

void testPiHoleNonQueryAndEdgeCases()
{
    PiHoleLogParser parser;
    ParsedEntry entry;

    const std::string nonQueries[] = {
        "Nov 23 14:00:04 dnsmasq[1234]: started, version pi-hole-v2.89 cachesize 10000",
        "Nov 23 14:00:04 dnsmasq[1234]: forwarded example.com to 1.1.1.1",
        "Nov 23 14:00:04 dnsmasq[1234]: reply example.com is 93.184.216.34",
        "Nov 23 14:00:04 dnsmasq[1234]: cached example.com is 93.184.216.34",
        "Nov 23 14:00:04 dnsmasq[1234]: gravity blocked ads.example.com is 0.0.0.0",
        "Nov 23 14:00:04 dnsmasq[1234]: regex blacklisted tracker.example.com is 0.0.0.0",
    };

    for (const auto &line : nonQueries)
    {
        check(parser.canDetect(line), "PiHole canDetect non-query line: " + line);
        check(!parser.parseLine(line, entry), "PiHole ignores non-query line: " + line);
    }

    // Domain normalization: uppercase + trailing dot
    check(parser.parseLine("Nov 23 14:00:04 dnsmasq[12]: query[A] Analytics.Example.COM. from 192.168.1.5", entry),
          "PiHole normalizes uppercase + trailing dot");
    check(entry.domain == "analytics.example.com", "PiHole normalized domain value");

    // Reject invalid domains / unrelated processes / malformed lines
    check(!parser.parseLine("Nov 23 14:00:04 dnsmasq[12]: query[A] . from 192.168.1.5", entry),
          "PiHole rejects bare root dot");
    check(!parser.parseLine("Nov 23 14:00:04 dnsmasq[12]: query[A] bad domain.com from 192.168.1.5", entry),
          "PiHole rejects domain with whitespace");
    check(!parser.parseLine("Nov 23 14:00:04 dnsmasq[12]: query[A] example.com", entry),
          "PiHole rejects missing from clause");
    check(!parser.parseLine("Nov 23 14:00:04 dnsmasq[12]: query[] example.com from 192.168.1.5", entry),
          "PiHole rejects empty query type");
    check(!parser.canDetect("Nov 23 14:00:04 sshd[999]: query[A] example.com from 192.168.1.5"),
          "PiHole rejects unrelated process");
    check(!parser.canDetect("Nov 23 14:00:04 dnsmasq-dhcp[12]: DHCPACK(eth0) 192.168.1.5"),
          "PiHole rejects dnsmasq-dhcp");
    check(!parser.canDetect("2026-01-15 10:23:45. dnsmasq[12]: query[A] example.com from 192.168.1.5"),
          "PiHole rejects malformed fractional timestamp");
}

void testAutoDetection()
{
    // Pipe-delimited detection and rewind
    {
        std::istringstream ss("\n\n2023-11-23 14:00:04 | REQUEST | example.com\n");
        auto parser = detectLogParser(ss);
        check(parser != nullptr, "detectLogParser finds PipeDelimited");
        if (parser)
        {
            check(parser->name() == "Pipe-delimited", "detectLogParser returns PipeDelimited name");
        }
        check(ss.tellg() == std::streampos(0), "detectLogParser rewinds stream");
    }

    // Pi-hole detection when startup lines precede queries
    {
        std::istringstream ss("Nov 23 14:00:00 dnsmasq[1234]: started, version pi-hole\n"
                              "Nov 23 14:00:01 dnsmasq[1234]: read /etc/pihole/custom.list\n"
                              "Nov 23 14:00:04 dnsmasq[1234]: query[A] example.com from 192.168.1.50\n");
        auto parser = detectLogParser(ss);
        check(parser != nullptr, "detectLogParser finds PiHole from startup lines");
        if (parser)
        {
            check(parser->name() == "Pi-hole / dnsmasq (Raspberry Pi OS)", "detectLogParser returns PiHole name");
        }
        check(ss.tellg() == std::streampos(0), "detectLogParser rewinds PiHole stream");
    }

    // Unrecognized log content
    {
        std::istringstream ss("just some random text\nanother unrelated line\n");
        auto parser = detectLogParser(ss);
        check(parser == nullptr, "detectLogParser returns nullptr for unrecognized content");
    }

    // Empty / whitespace-only stream
    {
        std::istringstream ss("\n\r\n");
        auto parser = detectLogParser(ss);
        check(parser == nullptr, "detectLogParser returns nullptr for empty lines");
    }
}
} // namespace

int main()
{
    testPipeDelimitedParser();
    testPiHoleClassicSyslog();
    testPiHoleV6IsoTimestamps();
    testPiHoleNonQueryAndEdgeCases();
    testAutoDetection();

    if (failures > 0)
    {
        std::cerr << failures << " test(s) failed.\n";
        return 1;
    }

    std::cout << "All log parser tests passed.\n";
    return 0;
}
