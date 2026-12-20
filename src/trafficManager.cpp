#include "trafficManager.h"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <limits>

trafficManager::trafficManager()
{
    // Reset
    count = 0;
    requests = nullptr;
}

// Loads the tracking blocklist into vector. Returns true on success, false if
// the file could not be opened after all retries.
bool trafficManager::blocklistLoader()
{
    std::string blocklist;
    std::cout << "Enter file name of your DNS blocklist including the extension: " << std::endl;
    std::cin >> blocklist;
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
        std::cin >> blocklist;
        file.open(blocklist);
        retries++;
    }

    // Store the validated filename for later use (e.g. appending domains)
    blocklistFile = blocklist;

    // Load the blocklist into a vector
    std::string currentLine;
    while (std::getline(file, currentLine))
    {
        if (currentLine.empty() == 0 && currentLine[0] != '#')
        {
            blocklistVector.push_back(currentLine);
        }
    }
    if (blocklistVector.empty())
    {
        std::cout << "No data message: Blocklist is empty.\n";
    }
    return true;
}

// Loads the log file into a vector. Returns true on success, false if the file
// could not be opened after all retries.
bool trafficManager::logLoader()
{
    std::string traffic_log;
    std::cout << "Enter the file name of your DNS log including the extension: " << std::endl;
    std::cin >> traffic_log;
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
        std::cin >> traffic_log;
        file.open(traffic_log);
        retries++;
    }

    std::string currentLine;
    while (std::getline(file, currentLine))
    {
        // Add current line to the vector as long as its not empty
        if (!currentLine.empty())
        {
            LogLines.push_back(currentLine);
        }
    }
    if (LogLines.empty())
    {
        std::cout << "No data message: Log file is empty.\n";
    }
    return true;
}

// Parse the raw log lines into a dynamically allocated array of base class
// pointers to network requests Parse the raw log lines into a dynamically
// allocated array of base class pointers to network requests
void trafficManager::networkParser()
{
    std::map<std::string, int> domainCounts;
    std::map<std::string, std::string> timestamps;

    // Loop through the raw lines we loaded in logLoader
    for (std::size_t j = 0; j < LogLines.size(); j++)
    {
        std::string currentLine = LogLines[j];

        // Isolate the timestamp and domain
        std::size_t firstPipe = currentLine.find('|');

        // Skip the line for wrong formatting
        if (firstPipe == std::string::npos || firstPipe == 0)
        {
            continue;
        }
        std::string timestamp = currentLine.substr(0, firstPipe);

        std::size_t secondPipe = currentLine.find('|', firstPipe + 1);
        std::size_t lineLength = currentLine.length();

        // Skip the line for wrong formatting
        if (secondPipe == std::string::npos || secondPipe + 2 >= lineLength)
        {
            continue;
        }
        std::string domain = currentLine.substr(secondPipe + 2);

        // Map handles the unique checking and frequency counting automatically
        domainCounts[domain]++;
        timestamps[domain] = timestamp;
    }

    // Construct q dynamic array of base class pointers
    count = domainCounts.size();

    // Free any previously allocated memory to prevent leaks
    if (requests != nullptr)
    {
        for (int i = 0; i < count; i++)
        {
            delete requests[i];
        }
        delete[] requests;
        requests = nullptr;
    }

    requests = new networkRequest *[count];

    int i = 0;
    for (auto const &pair : domainCounts)
    {
        std::string domain = pair.first;
        int requestCount = pair.second;
        std::string timestamp = timestamps[domain];

        // Make the class objects based on the rule
        std::vector<std::string> trackerKeywords = {"telemetry", "metrics", "analytics", "tracker",     "tracking",
                                                    "beacon",    "pixel",   "adservice", "doubleclick", "crashlytics"};

        bool isTracker = false;
        // Classify
        for (std::size_t k = 0; k < trackerKeywords.size(); k++)
        {
            if (domain.find(trackerKeywords[k]) != std::string::npos)
            {
                isTracker = true;
                break;
            }
        }

        // Creating either telemetry or standard based on findings
        if (isTracker)
        {
            requests[i] = new telemetryRequest(domain, timestamp, requestCount);
        }
        else
        {
            requests[i] = new standardRequest(domain, timestamp, requestCount);
        }
        i++;
    }
}

// Cross-reference log against the blocklist
void trafficManager::crossReference()
{
    // Check if the domain is in the blocklist
    for (int i = 0; i < count; i++)
    {
        for (std::size_t j = 0; j < blocklistVector.size(); j++)
        {
            if (requests[i]->getDomain() == blocklistVector[j])
            {
                requests[i]->flagAsBlocked();
                break;
            }
        }
        // Before restarting the loop also calculate threat score
        requests[i]->calculateThreatScore();
    }
}

// Rank the threats
void trafficManager::rankThreat()
{
    // Sort q with custom rule
    // The highest threat scores will come first q[0]
    std::sort(requests, requests + count,
              [](networkRequest *a, networkRequest *b) { return a->getThreatScore() > b->getThreatScore(); });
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
    std::ifstream file(blocklist);
    if (!file)
    {
        std::cout << "Failed to open: " << blocklist;
        return false;
    }
    char ch;
    char lastChar = '\n';
    while (file.get(ch))
    {
        lastChar = ch;
    }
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

void trafficManager::displayThreats(const std::string &level1, const std::string &level2,
                                    const std::string &headerPrefix, const std::string &headerSuffix, bool allowActions)
{
    std::string actionChoice;
    int threatCount;

    std::cout << "How many threats would you like to view? ";

    // Force valid input, with max 3 attempts before giving up
    int retries = 0;
    const int maxRetries = 3;
    while (!(std::cin >> threatCount) || threatCount < 1)
    {
        std::cout << "Please enter a valid number: ";
        // Distinguish a true end-of-input from a bad entry
        if (std::cin.eof())
        {
            std::cout << "\nNo more input available. Exiting." << std::endl;
            exit(1);
        }
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        retries++;
        if (retries >= maxRetries)
        {
            std::cout << "Too many invalid attempts. Exiting." << std::endl;
            exit(1);
        }
    }

    // Count how many matching threats exist
    int actualAvailable = 0;
    for (int i = 0; i < count; i++)
    {
        if (requests[i]->getThreatLevel() == level1 || (!level2.empty() && requests[i]->getThreatLevel() == level2))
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
    int displayed = 0;
    for (int i = 0; displayed < threatCount && i < count; i++)
    {
        if (requests[i]->getThreatLevel() != level1 && (level2.empty() || requests[i]->getThreatLevel() != level2))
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
                std::cout << "Too many invalid attempts. Exiting." << std::endl;
                exit(1);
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
                requests[i]->flagAsBlocked();
            }
        }
        else if (actionChoice == "S" || actionChoice == "s")
        {
            std::cout << "The domain: " << requests[i]->getDomain() << " has been skipped.\n" << std::endl;
        }
        else if (actionChoice == "Q" || actionChoice == "q")
        {
            std::cout << "Exiting review...\n" << std::endl;
            return;
        }
    }
}

// Review statistics of any objects marked as telemetry
void trafficManager::reviewTelemetryThreats()
{
    displayThreats("CRITICAL", "TRACKER", "TELEMETRY THREAT REVIEW ", " WORST OFFENDER(S)", true);
}

// Review statistics of any objects marked unknown
void trafficManager::reviewUnknownThreats()
{
    displayThreats("UNKNOWN", "", "THREAT REVIEW ", " WORST UNKNOWN OFFENDER(S)", true);
}

// Only prints the statistics for threats marked blocked
void trafficManager::reviewBlockedThreats()
{
    displayThreats("BLOCKED", "", "BLOCKED REQUESTS", "", false);
}

// Review objects marked safe
void trafficManager::reviewSafeRequests()
{
    displayThreats("SAFE", "", "SAFE REQUESTS", "", true);
}

// Free Memory
trafficManager::~trafficManager()
{
    // Delete individual objects then the array
    for (int i = 0; i < count; i++)
    {
        delete requests[i];
    }
    delete[] requests;
}

// Copy Constructor Implementation
trafficManager::trafficManager(const trafficManager &other)
{
    count = other.count;
    blocklistVector = other.blocklistVector;
    LogLines = other.LogLines;

    requests = new networkRequest *[count];
    for (int i = 0; i < count; i++)
    {
        requests[i] = copyRequest(*other.requests[i]);
    }
}

// Overloaded assignment operator
trafficManager &trafficManager::operator=(const trafficManager &other)
{
    if (this == &other)
    {
        return *this;
    }
    // Clean up the old memory first
    for (int i = 0; i < count; i++)
    {
        delete requests[i];
    }
    delete[] requests;
    // Copy the new memory
    count = other.count;
    blocklistVector = other.blocklistVector;
    LogLines = other.LogLines;

    requests = new networkRequest *[count];
    for (int i = 0; i < count; i++)
    {
        requests[i] = copyRequest(*other.requests[i]);
    }
    return *this;
}

// Helper function to clone a single request object, avoiding duplicate logic in Rule of Three
networkRequest *trafficManager::copyRequest(const networkRequest &other)
{
    // Identify the concrete type by checking domain keywords (same logic as parser)
    std::vector<std::string> trackerKeywords = {"telemetry", "metrics", "analytics", "tracker",     "tracking",
                                                "beacon",    "pixel",   "adservice", "doubleclick", "crashlytics"};

    bool isTracker = false;
    for (std::size_t k = 0; k < trackerKeywords.size(); k++)
    {
        if (other.getDomain().find(trackerKeywords[k]) != std::string::npos)
        {
            isTracker = true;
            break;
        }
    }

    networkRequest *newReq = nullptr;
    if (isTracker)
    {
        newReq = new telemetryRequest(other.getDomain(), other.getTimestamp(), other.getRequestCount());
    }
    else
    {
        newReq = new standardRequest(other.getDomain(), other.getTimestamp(), other.getRequestCount());
    }

    // Restore mutable state that isn't part of the constructor arguments
    if (other.getIsBlocked())
    {
        newReq->flagAsBlocked();
    }
    newReq->calculateThreatScore();

    return newReq;
}
