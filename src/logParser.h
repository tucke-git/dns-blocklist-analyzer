#ifndef LOGPARSER_H
#define LOGPARSER_H

#include <cstddef>
#include <istream>
#include <memory>
#include <string>
#include <vector>

struct ParsedEntry
{
    std::string timestamp;
    std::string domain;
};

class LogParser
{
  public:
    virtual ~LogParser() = default;

    // Human-readable name displayed when this format is detected
    virtual std::string name() const = 0;

    // Returns true if the line matches this format's signature
    // (even if the line itself is a non-query record that should be skipped)
    virtual bool canDetect(const std::string &line) const = 0;

    // Extracts a DNS query entry from the line; returns false for non-query or malformed lines
    virtual bool parseLine(const std::string &line, ParsedEntry &entry) const = 0;
};

// Existing format: <timestamp> | <field> | <domain>
class PipeDelimitedParser : public LogParser
{
  public:
    std::string name() const override;
    bool canDetect(const std::string &line) const override;
    bool parseLine(const std::string &line, ParsedEntry &entry) const override;
};

// Raspberry Pi OS format: Pi-hole / dnsmasq (classic syslog & Pi-hole v6 ISO timestamps)
class PiHoleLogParser : public LogParser
{
  public:
    std::string name() const override;
    bool canDetect(const std::string &line) const override;
    bool parseLine(const std::string &line, ParsedEntry &entry) const override;
};

// Strips a trailing '\r' for CRLF line endings
void stripTrailingCR(std::string &line);

// Returns all supported log parsers in detection priority order
std::vector<std::unique_ptr<LogParser>> createDefaultParsers();

// Inspects up to maxLines non-empty lines from stream, rewinds to beginning,
// and returns the matching parser (or nullptr if none matched)
std::unique_ptr<LogParser> detectLogParser(std::istream &stream, std::size_t maxLines = 200);

#endif
