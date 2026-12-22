#include "trafficManager.h"
#include "logParser.h"
#include "networkRequest.h"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <unordered_map>

// Loads the tracking blocklist into blocklistSet. Returns true on success, false if
// the file could not be opened after all retries.
bool trafficManager::blocklistLoader()
{
    std::string blocklist;
    std::cout << "Enter file name of your DNS blocklist including the extension: " << std::endl;
    std::getline(std::cin >> std::ws, blocklist);
    std::ifstream file(blocklist);

    // Force a valid input, with max 3 attempts before giving up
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
        // Distinguish a true end-of-input from a bad entry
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

    // Store the validated filename for later use (e.g. appending domains)
    blocklistFile = blocklist;

    // Load the blocklist into a hash set for O(1) average lookup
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

// Prompts for and validates the log file path. Returns true on success, false if
// the file could not be opened after all retries.
bool trafficManager::logLoader()
{
    std::string traffic_log;
    std::cout << "Enter the file name of your DNS log including the extension: " << std::endl;
    std::getline(std::cin >> std::ws, traffic_log);
    std::ifstream file(traffic_log);

    // Force a valid input, with max 3 attempts before giving up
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
        // Distinguish a true end-of-input from a bad entry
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

// Stream logFile line-by-line into a vector of unique_ptrs to polymorphic networkRequest objects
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

    // Detect if file is completely empty before format sniffing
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

        // Single O(1) average hash-map lookup updates both count and latest timestamp
        DomainStats &stats = domainStats[entry.domain];
        stats.count++;
        stats.latestTimestamp = std::move(entry.timestamp);
    }

    if (domainStats.empty())
    {
        std::cout << "No DNS query entries found in log file.\n";
    }

    // Clear any previously stored requests (unique_ptr automatically frees them)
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
        // Classify
        for (const auto &keyword : trackerKeywords)
        {
            if (domain.find(keyword) != std::string::npos)
            {
                isTracker = true;
                break;
            }
        }

        // Creating either telemetry or standard based on findings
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

// Cross-reference log against the blocklist
void trafficManager::crossReference()
{
    // Check if the domain is in the blocklist (O(1) average lookup via hash set)
    for (const auto &req : requests)
    {
        if (blocklistSet.find(req->getDomain()) != blocklistSet.end())
        {
            req->flagAsBlocked();
        }
        // Before restarting the loop also calculate threat score
        req->calculateThreatScore();
    }
}

// Rank the threats
void trafficManager::rankThreat()
{
    // Sort requests with custom rule: highest threat scores come first (requests[0])
    std::sort(requests.begin(), requests.end(),
              [](const std::unique_ptr<networkRequest> &a, const std::unique_ptr<networkRequest> &b)
              { return a->getThreatScore() > b->getThreatScore(); });
}

// This will be called to append current object domain to the blocklist they
// provide
void trafficManager::appendDomain(const std::string &domain)
{
    std::ofstream file(blocklistFile, std::ios::app);

    // Check if file opened successfully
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

    // Check if write succeeded
    if (file.fail())
    {
        std::cerr << "Error: Failed to write to " << blocklistFile << "\n";
        return;
    }

    std::cout << domain << " has been appended to: " << blocklistFile << '\n' << std::endl;
}

// Check if the blocklist already has a newline at EOF
// If new line is needed returns true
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

// Routing the user to their chosen program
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

    // Force valid input, with max 3 attempts before giving up
    int retries = 0;
    const int maxRetries = 3;
    while (!(std::cin >> threatCount) || threatCount < 1)
    {
        // Distinguish a true end-of-input from a bad entry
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

    // Count how many matching threats exist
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

    // Shrink the threat count if asked for too many
    if (threatCount > actualAvailable)
    {
        threatCount = actualAvailable;
    }

    // Printing the summary
    if (headerSuffix.empty())
    {
        std::cout << "\n--- " << headerPrefix << " ---\n" << std::endl;
    }
    else
    {
        std::cout << "\n--- " << headerPrefix << threatCount << headerSuffix << " ---\n" << std::endl;
    }

    // To show properly how many threats have been displayed so far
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
                  << "Threat: " << requests[i]->getThreatLevel() << " | Ping Count: " << requests[i]->getRequestCount()
                  << '\n';

        if (!allowActions)
        {
            std::cout << std::endl;
            continue;
        }

        std::cout << "Action: [A]ppend to Blocklist | [S]kip | [Q]uit Review:\n" << std::endl;

        // Loop until valid action or max retries reached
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
            // Distinguish a true end-of-input from a bad entry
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

// Review statistics of any objects marked as telemetry
void trafficManager::reviewTelemetryThreats()
{
    displayThreats(networkRequest::CRITICAL, networkRequest::TRACKER, "TELEMETRY THREAT REVIEW ", " WORST OFFENDER(S)",
                   true);
}

// Review statistics of any objects marked unknown
void trafficManager::reviewUnknownThreats()
{
    displayThreats(networkRequest::UNKNOWN, networkRequest::UNKNOWN, "THREAT REVIEW ", " WORST UNKNOWN OFFENDER(S)",
                   true);
}

// Only prints the statistics for threats marked blocked
void trafficManager::reviewBlockedThreats()
{
    displayThreats(networkRequest::BLOCKED, networkRequest::BLOCKED, "BLOCKED REQUESTS", "", false);
}

// Review objects marked safe
void trafficManager::reviewSafeRequests()
{
    displayThreats(networkRequest::SAFE, networkRequest::SAFE, "SAFE REQUESTS", "", true);
}

// Copy Constructor Implementation
trafficManager::trafficManager(const trafficManager &other)
    : blocklistSet(other.blocklistSet), logFile(other.logFile), blocklistFile(other.blocklistFile)
{
    requests.reserve(other.requests.size());
    for (const auto &req : other.requests)
    {
        requests.push_back(req->clone());
    }
}

// Copy Assignment Operator Implementation
trafficManager &trafficManager::operator=(const trafficManager &other)
{
    if (this == &other)
    {
        return *this;
    }

    // Build the deep copy first so this object stays valid if anything throws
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
