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

    virtual std::string name() const = 0;

    // Matches the format header even for non-query lines
    virtual bool canDetect(const std::string &line) const = 0;

    // Returns false for non-query or malformed lines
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

void stripTrailingCR(std::string &line);

std::vector<std::unique_ptr<LogParser>> createDefaultParsers();

// Sniffs up to maxLines non-empty lines and rewinds stream to the start
std::unique_ptr<LogParser> detectLogParser(std::istream &stream, std::size_t maxLines = 200);

#endif
