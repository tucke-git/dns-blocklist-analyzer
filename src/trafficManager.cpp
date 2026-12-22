#include "trafficManager.h"
#include "logParser.h"
#include "networkRequest.h"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <unordered_map>

bool trafficManager::blocklistLoader()
{
    std::string blocklist;
    std::cout << "Enter file name of your DNS blocklist including the extension: " << std::endl;
    std::getline(std::cin >> std::ws, blocklist);
    std::ifstream file(blocklist);

    int retries = 0;
    const int maxRetries = 3;
    while (!file)
    {
        std::cout << "Failed to open: " << blocklist << std::endl;
        if (retries >= maxRetries - 1)
        {
            std::cout << "Too many invalid attempts. Giving up on blocklist." << std::endl;
            return false;
        }
        std::cout << "Enter a valid blocklist file path: ";
        if (std::cin.eof())
        {
            std::cout << "\nNo more input available. Giving up on blocklist." << std::endl;
            return false;
        }
        file.clear();
        blocklist = "";
        std::getline(std::cin >> std::ws, blocklist);
        file.open(blocklist);
        retries++;
    }

    // Save path so appendDomain() can write back to it
    blocklistFile = blocklist;

    blocklistSet.clear();
    std::string currentLine;
    while (std::getline(file, currentLine))
    {
        stripTrailingCR(currentLine);
        if (!currentLine.empty() && currentLine[0] != '#')
        {
            blocklistSet.insert(currentLine);
        }
    }
    if (blocklistSet.empty())
    {
        std::cout << "No data message: Blocklist is empty.\n";
    }
    return true;
}

bool trafficManager::logLoader()
{
    std::string traffic_log;
    std::cout << "Enter the file name of your DNS log including the extension: " << std::endl;
    std::getline(std::cin >> std::ws, traffic_log);
    std::ifstream file(traffic_log);

    int retries = 0;
    const int maxRetries = 3;
    while (!file)
    {
        std::cout << "Failed to open: " << traffic_log << std::endl;
        if (retries >= maxRetries - 1)
        {
            std::cout << "Too many invalid attempts. Giving up on traffic log." << std::endl;
            return false;
        }
        if (std::cin.eof())
        {
            std::cout << "\nNo more input available. Giving up on traffic log." << std::endl;
            return false;
        }
        file.clear();
        traffic_log = "";
        std::cout << "Enter a valid traffic log file path: ";
        std::getline(std::cin >> std::ws, traffic_log);
        file.open(traffic_log);
        retries++;
    }

    logFile = traffic_log;
    return true;
}

void trafficManager::networkParser()
{
    std::ifstream file(logFile);
    if (!file)
    {
        std::cerr << "Error: Could not open " << logFile << " for parsing.\n";
        requests.clear();
        return;
    }

    struct DomainStats
    {
        int count = 0;
        std::string latestTimestamp;
    };
    std::unordered_map<std::string, DomainStats> domainStats;

    if (file.peek() == std::ifstream::traits_type::eof())
    {
        std::cout << "No data message: Log file is empty.\n";
        requests.clear();
        return;
    }

    std::unique_ptr<LogParser> parser = detectLogParser(file);
    if (!parser)
    {
        bool hasNonEmptyLine = false;
        std::string checkLine;
        while (std::getline(file, checkLine))
        {
            stripTrailingCR(checkLine);
            if (!checkLine.empty())
            {
                hasNonEmptyLine = true;
                break;
            }
        }
        if (!hasNonEmptyLine)
        {
            std::cout << "No data message: Log file is empty.\n";
        }
        else
        {
            std::cout << "Warning: Unrecognized log format in " << logFile << ".\n";
        }
        requests.clear();
        return;
    }
    std::cout << "Detected log format: " << parser->name() << '\n';

    std::string currentLine;
    while (std::getline(file, currentLine))
    {
        stripTrailingCR(currentLine);
        if (currentLine.empty())
        {
            continue;
        }

        ParsedEntry entry;
        if (!parser->parseLine(currentLine, entry))
        {
            continue;
        }

        DomainStats &stats = domainStats[entry.domain];
        stats.count++;
        stats.latestTimestamp = std::move(entry.timestamp);
    }

    if (domainStats.empty())
    {
        std::cout << "No DNS query entries found in log file.\n";
    }

    requests.clear();
    requests.reserve(domainStats.size());

    const std::vector<std::string> trackerKeywords = {"telemetry",   "metrics",    "analytics", "tracker",
                                                      "tracking",    "beacon",     "pixel",     "adservice",
                                                      "doubleclick", "crashlytics"};

    for (auto &pair : domainStats)
    {
        const std::string &domain = pair.first;
        DomainStats &stats = pair.second;

        bool isTracker = false;
        for (const auto &keyword : trackerKeywords)
        {
            if (domain.find(keyword) != std::string::npos)
            {
                isTracker = true;
                break;
            }
        }

        if (isTracker)
        {
            requests.push_back(
                std::make_unique<telemetryRequest>(domain, std::move(stats.latestTimestamp), stats.count));
        }
        else
        {
            requests.push_back(
                std::make_unique<standardRequest>(domain, std::move(stats.latestTimestamp), stats.count));
        }
    }
}

void trafficManager::crossReference()
{
    for (const auto &req : requests)
    {
        if (blocklistSet.find(req->getDomain()) != blocklistSet.end())
        {
            req->flagAsBlocked();
        }
        req->calculateThreatScore();
    }
}

void trafficManager::rankThreat()
{
    // Sort highest threat score first
    std::sort(requests.begin(), requests.end(),
              [](const std::unique_ptr<networkRequest> &a, const std::unique_ptr<networkRequest> &b)
              { return a->getThreatScore() > b->getThreatScore(); });
}

void trafficManager::appendDomain(const std::string &domain)
{
    std::ofstream file(blocklistFile, std::ios::app);

    if (!file.is_open())
    {
        std::cerr << "Error: Could not open " << blocklistFile << " for writing.\n";
        return;
    }

    if (!needsNewLine(blocklistFile))
    {
        file << domain << '\n';
    }
    else
    {
        file << '\n' << domain << '\n';
    }

    file.close();

    if (file.fail())
    {
        std::cerr << "Error: Failed to write to " << blocklistFile << "\n";
        return;
    }

    std::cout << domain << " has been appended to: " << blocklistFile << '\n' << std::endl;
}

bool trafficManager::needsNewLine(const std::string &blocklist)
{
    std::ifstream file(blocklist, std::ios::binary | std::ios::ate);
    if (!file)
    {
        std::cout << "Blocklist file failed to open." << '\n';
        return false;
    }
    if (file.tellg() <= 0)
    {
        return false;
    }
    file.seekg(-1, std::ios::end);
    char lastChar = '\n';
    file.get(lastChar);
    return lastChar != '\n';
}

void trafficManager::userChoice(int programChoice)
{
    switch (programChoice)
    {
    case 1:
        reviewTelemetryThreats();
        break;
    case 2:
        reviewUnknownThreats();
        break;
    case 3:
        reviewBlockedThreats();
        break;
    case 4:
        reviewSafeRequests();
        break;
    default:
        std::cout << "Invalid menu choice.\n";
        break;
    }
}

void trafficManager::displayThreats(const networkRequest::threatLevel &level1,
                                    const networkRequest::threatLevel &level2, const std::string &headerPrefix,
                                    const std::string &headerSuffix, bool allowActions)
{
    std::string actionChoice;
    int threatCount;

    std::cout << "How many threats would you like to view? ";

    int retries = 0;
    const int maxRetries = 3;
    while (!(std::cin >> threatCount) || threatCount < 1)
    {
        if (std::cin.eof())
        {
            std::cout << "\nNo more input available. Returning to menu." << std::endl;
            return;
        }
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        retries++;
        if (retries >= maxRetries)
        {
            std::cout << "Too many invalid attempts. Returning to menu." << std::endl;
            return;
        }
        std::cout << "Please enter a valid number: ";
    }

    int actualAvailable = 0;
    for (const auto &req : requests)
    {
        if (req->getThreatEnum() == level1 || req->getThreatEnum() == level2)
        {
            actualAvailable++;
        }
    }

    if (actualAvailable == 0)
    {
        std::cout << "No requests found in this category \n\n";
        return;
    }

    if (threatCount > actualAvailable)
    {
        threatCount = actualAvailable;
    }

    if (headerSuffix.empty())
    {
        std::cout << "\n--- " << headerPrefix << " ---\n" << std::endl;
    }
    else
    {
        std::cout << "\n--- " << headerPrefix << threatCount << headerSuffix << " ---\n" << std::endl;
    }

    bool modified = false;
    int displayed = 0;
    for (std::size_t i = 0; displayed < threatCount && i < requests.size(); i++)
    {
        if (requests[i]->getThreatEnum() != level1 && requests[i]->getThreatEnum() != level2)
        {
            continue;
        }
        displayed++;
        std::cout << "Threat " << displayed << '/' << threatCount << ": " << requests[i]->getDomain() << '\n'
                  << "Threat: " << requests[i]->getThreatLevel() << " | Ping Count: " << requests[i]->getRequestCount();
        if (!requests[i]->getTimestamp().empty())
        {
            std::cout << " | Last Seen: " << requests[i]->getTimestamp();
        }
        std::cout << '\n';

        if (!allowActions)
        {
            std::cout << std::endl;
            continue;
        }

        std::cout << "Action: [A]ppend to Blocklist | [S]kip | [Q]uit Review:\n" << std::endl;

        int actionRetries = 0;
        const int maxActionRetries = 3;
        while (true)
        {
            std::cin >> actionChoice;
            if (actionChoice == "A" || actionChoice == "a" || actionChoice == "S" || actionChoice == "s" ||
                actionChoice == "Q" || actionChoice == "q")
            {
                break;
            }
            if (std::cin.eof())
            {
                std::cout << "\nNo more input available. Exiting review." << std::endl;
                return;
            }
            std::cout << "Enter a valid option: A(Append) // S(Skip) // Q(Quit)\n";
            actionRetries++;
            if (actionRetries >= maxActionRetries)
            {
                std::cout << "Too many invalid attempts. Exiting review." << std::endl;
                if (modified)
                {
                    rankThreat();
                }
                return;
            }
        }

        if (actionChoice == "A" || actionChoice == "a")
        {
            if (requests[i]->getIsBlocked())
            {
                std::cout << requests[i]->getDomain() << " is already on the blocklist.\n" << std::endl;
            }
            else
            {
                appendDomain(requests[i]->getDomain());
                blocklistSet.insert(requests[i]->getDomain());
                requests[i]->flagAsBlocked();
                requests[i]->calculateThreatScore();
                modified = true;
            }
        }
        else if (actionChoice == "S" || actionChoice == "s")
        {
            std::cout << "The domain: " << requests[i]->getDomain() << " has been skipped.\n" << std::endl;
        }
        else if (actionChoice == "Q" || actionChoice == "q")
        {
            std::cout << "Exiting review...\n" << std::endl;
            if (modified)
            {
                rankThreat();
            }
            return;
        }
    }

    if (modified)
    {
        rankThreat();
    }
}

void trafficManager::reviewTelemetryThreats()
{
    displayThreats(networkRequest::CRITICAL, networkRequest::TRACKER, "TELEMETRY THREAT REVIEW ", " WORST OFFENDER(S)",
                   true);
}

void trafficManager::reviewUnknownThreats()
{
    displayThreats(networkRequest::UNKNOWN, networkRequest::UNKNOWN, "THREAT REVIEW ", " WORST UNKNOWN OFFENDER(S)",
                   true);
}

void trafficManager::reviewBlockedThreats()
{
    displayThreats(networkRequest::BLOCKED, networkRequest::BLOCKED, "BLOCKED REQUESTS", "", false);
}

void trafficManager::reviewSafeRequests()
{
    displayThreats(networkRequest::SAFE, networkRequest::SAFE, "SAFE REQUESTS", "", true);
}

trafficManager::trafficManager(const trafficManager &other)
    : blocklistSet(other.blocklistSet), logFile(other.logFile), blocklistFile(other.blocklistFile)
{
    requests.reserve(other.requests.size());
    for (const auto &req : other.requests)
    {
        requests.push_back(req->clone());
    }
}

trafficManager &trafficManager::operator=(const trafficManager &other)
{
    if (this == &other)
    {
        return *this;
    }

    // Copy first so *this stays unchanged if an allocation fails
    std::vector<std::unique_ptr<networkRequest>> copiedRequests;
    copiedRequests.reserve(other.requests.size());
    for (const auto &req : other.requests)
    {
        copiedRequests.push_back(req->clone());
    }

    blocklistSet = other.blocklistSet;
    logFile = other.logFile;
    blocklistFile = other.blocklistFile;
    requests = std::move(copiedRequests);
    return *this;
}
