#include "logParser.h"
#include <cctype>

namespace
{
bool isAsciiAlpha(char c)
{
    return std::isalpha(static_cast<unsigned char>(c)) != 0;
}

bool isAsciiDigit(char c)
{
    return std::isdigit(static_cast<unsigned char>(c)) != 0;
}

bool isAsciiSpace(char c)
{
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

// Matches classic syslog timestamp: "Nov 23 14:00:04" or "Dec  1 08:05:12"
bool extractSyslogTimestamp(const std::string &line, std::string &timestamp)
{
    if (line.size() < 16)
    {
        return false;
    }
    if (!isAsciiAlpha(line[0]) || !isAsciiAlpha(line[1]) || !isAsciiAlpha(line[2]) || line[3] != ' ')
    {
        return false;
    }
    if ((line[4] != ' ' && !isAsciiDigit(line[4])) || !isAsciiDigit(line[5]) || line[6] != ' ')
    {
        return false;
    }
    if (!isAsciiDigit(line[7]) || !isAsciiDigit(line[8]) || line[9] != ':' || !isAsciiDigit(line[10]) ||
        !isAsciiDigit(line[11]) || line[12] != ':' || !isAsciiDigit(line[13]) || !isAsciiDigit(line[14]) ||
        !isAsciiSpace(line[15]))
    {
        return false;
    }
    timestamp = line.substr(0, 15);
    return true;
}

// Matches ISO / Pi-hole v6 timestamp:
//   "2026-01-15 10:23:45"
//   "2026-01-15 10:23:45.123"
//   "2026-01-15T10:23:45+00:00"
//   "2026-01-15T10:23:45.123456Z"
bool extractIsoTimestamp(const std::string &line, std::string &timestamp)
{
    if (line.size() < 20)
    {
        return false;
    }
    for (std::size_t i = 0; i < 4; ++i)
    {
        if (!isAsciiDigit(line[i]))
        {
            return false;
        }
    }
    if (line[4] != '-' || !isAsciiDigit(line[5]) || !isAsciiDigit(line[6]) || line[7] != '-' ||
        !isAsciiDigit(line[8]) || !isAsciiDigit(line[9]))
    {
        return false;
    }
    if (line[10] != ' ' && line[10] != 'T')
    {
        return false;
    }
    if (!isAsciiDigit(line[11]) || !isAsciiDigit(line[12]) || line[13] != ':' || !isAsciiDigit(line[14]) ||
        !isAsciiDigit(line[15]) || line[16] != ':' || !isAsciiDigit(line[17]) || !isAsciiDigit(line[18]))
    {
        return false;
    }

    std::size_t pos = 19;

    // Optional fractional seconds (e.g. ".123" or ".123456")
    if (pos < line.size() && line[pos] == '.')
    {
        ++pos;
        std::size_t fracStart = pos;
        while (pos < line.size() && isAsciiDigit(line[pos]))
        {
            ++pos;
        }
        if (pos == fracStart)
        {
            return false;
        }
    }

    // Optional timezone suffix: 'Z', '+HH:MM', '-HH:MM', '+HHMM', '-HHMM'
    if (pos < line.size() && line[pos] == 'Z')
    {
        ++pos;
    }
    else if (pos < line.size() && (line[pos] == '+' || line[pos] == '-'))
    {
        ++pos;
        if (pos + 4 <= line.size() && isAsciiDigit(line[pos]) && isAsciiDigit(line[pos + 1]))
        {
            pos += 2;
            if (pos < line.size() && line[pos] == ':')
            {
                ++pos;
            }
            if (pos + 2 <= line.size() && isAsciiDigit(line[pos]) && isAsciiDigit(line[pos + 1]))
            {
                pos += 2;
            }
            else
            {
                return false;
            }
        }
        else
        {
            return false;
        }
    }

    if (pos >= line.size() || !isAsciiSpace(line[pos]))
    {
        return false;
    }

    timestamp = line.substr(0, pos);
    return true;
}

bool isPiHoleProcessToken(const std::string &token)
{
    if (token == "dnsmasq" || token == "pihole-FTL")
    {
        return true;
    }

    const std::string dnsmasqPrefix = "dnsmasq[";
    const std::string ftlPrefix = "pihole-FTL[";
    std::size_t prefixLen = 0;

    if (token.compare(0, dnsmasqPrefix.size(), dnsmasqPrefix) == 0)
    {
        prefixLen = dnsmasqPrefix.size();
    }
    else if (token.compare(0, ftlPrefix.size(), ftlPrefix) == 0)
    {
        prefixLen = ftlPrefix.size();
    }
    else
    {
        return false;
    }

    if (token.size() <= prefixLen + 1 || token.back() != ']')
    {
        return false;
    }
    for (std::size_t i = prefixLen; i < token.size() - 1; ++i)
    {
        if (!isAsciiDigit(token[i]))
        {
            return false;
        }
    }
    return true;
}

// Validates a Pi-hole / dnsmasq header line and extracts its timestamp and colon index.
bool extractPiHoleHeader(const std::string &line, std::string &timestamp, std::size_t &colonPos)
{
    if (!extractSyslogTimestamp(line, timestamp) && !extractIsoTimestamp(line, timestamp))
    {
        return false;
    }

    colonPos = line.find(": ", timestamp.size());
    if (colonPos == std::string::npos || colonPos <= timestamp.size())
    {
        return false;
    }

    std::size_t tokenEnd = colonPos;
    std::size_t tokenStart = tokenEnd;
    while (tokenStart > timestamp.size() && !isAsciiSpace(line[tokenStart - 1]))
    {
        --tokenStart;
    }

    std::string processToken = line.substr(tokenStart, tokenEnd - tokenStart);
    return isPiHoleProcessToken(processToken);
}

bool normalizePiHoleDomain(std::string &domain)
{
    if (domain.empty())
    {
        return false;
    }

    // Reject domains containing whitespace
    for (char c : domain)
    {
        if (isAsciiSpace(c))
        {
            return false;
        }
    }

    // Strip a single trailing FQDN root dot, rejecting bare "."
    if (domain.back() == '.')
    {
        domain.pop_back();
    }
    if (domain.empty())
    {
        return false;
    }

    // ASCII-lowercase for consistent grouping, blocklist lookup, and tracker matching
    for (char &c : domain)
    {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return true;
}
} // namespace

void stripTrailingCR(std::string &line)
{
    if (!line.empty() && line.back() == '\r')
    {
        line.pop_back();
    }
}

std::string PipeDelimitedParser::name() const
{
    return "Pipe-delimited";
}

bool PipeDelimitedParser::canDetect(const std::string &line) const
{
    ParsedEntry dummy;
    return parseLine(line, dummy);
}

bool PipeDelimitedParser::parseLine(const std::string &line, ParsedEntry &entry) const
{
    // Expect format: <timestamp> | <field> | <domain>
    std::size_t firstPipe = line.find('|');
    if (firstPipe == std::string::npos || firstPipe < 2 || line[firstPipe - 1] != ' ' ||
        firstPipe + 1 >= line.length() || line[firstPipe + 1] != ' ')
    {
        return false;
    }

    std::size_t secondPipe = line.find('|', firstPipe + 2);
    if (secondPipe == std::string::npos || secondPipe < firstPipe + 4 || line[secondPipe - 1] != ' ' ||
        secondPipe + 2 >= line.length() || line[secondPipe + 1] != ' ')
    {
        return false;
    }

    std::string timestamp = line.substr(0, firstPipe - 1);
    std::string domain = line.substr(secondPipe + 2);
    if (domain.empty())
    {
        return false;
    }

    entry.timestamp = std::move(timestamp);
    entry.domain = std::move(domain);
    return true;
}

std::string PiHoleLogParser::name() const
{
    return "Pi-hole / dnsmasq (Raspberry Pi OS)";
}

bool PiHoleLogParser::canDetect(const std::string &line) const
{
    std::string timestamp;
    std::size_t colonPos = 0;
    return extractPiHoleHeader(line, timestamp, colonPos);
}

bool PiHoleLogParser::parseLine(const std::string &line, ParsedEntry &entry) const
{
    std::string timestamp;
    std::size_t colonPos = 0;
    if (!extractPiHoleHeader(line, timestamp, colonPos))
    {
        return false;
    }

    // Only count DNS query lines: "<header>: query[<type>] <domain> from <client>"
    const std::string queryMarker = ": query[";
    if (line.compare(colonPos, queryMarker.size(), queryMarker) != 0)
    {
        return false;
    }

    std::size_t typeEnd = line.find("] ", colonPos + queryMarker.size());
    if (typeEnd == std::string::npos || typeEnd == colonPos + queryMarker.size())
    {
        return false;
    }

    std::size_t domainStart = typeEnd + 2;
    const std::string fromMarker = " from ";
    std::size_t fromPos = line.find(fromMarker, domainStart);
    if (fromPos == std::string::npos || fromPos == domainStart)
    {
        return false;
    }

    std::string domain = line.substr(domainStart, fromPos - domainStart);
    if (!normalizePiHoleDomain(domain))
    {
        return false;
    }

    entry.timestamp = std::move(timestamp);
    entry.domain = std::move(domain);
    return true;
}

std::vector<std::unique_ptr<LogParser>> createDefaultParsers()
{
    std::vector<std::unique_ptr<LogParser>> parsers;
    parsers.push_back(std::make_unique<PiHoleLogParser>());
    parsers.push_back(std::make_unique<PipeDelimitedParser>());
    return parsers;
}

std::unique_ptr<LogParser> detectLogParser(std::istream &stream, std::size_t maxLines)
{
    std::vector<std::unique_ptr<LogParser>> parsers = createDefaultParsers();
    std::unique_ptr<LogParser> matchedParser;

    std::string line;
    std::size_t inspected = 0;
    while (inspected < maxLines && std::getline(stream, line))
    {
        stripTrailingCR(line);
        if (line.empty())
        {
            continue;
        }
        ++inspected;

        for (auto &candidate : parsers)
        {
            if (candidate->canDetect(line))
            {
                matchedParser = std::move(candidate);
                break;
            }
        }
        if (matchedParser)
        {
            break;
        }
    }

    // Rewind stream so the caller can parse from the beginning
    stream.clear();
    stream.seekg(0, std::ios::beg);
    return matchedParser;
}
