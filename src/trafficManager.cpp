#include "trafficManager.h"
#include <algorithm>
#include <fstream>
#include <iostream>

using namespace std;

trafficManager::trafficManager() {
  // Reset
  count = 0;
  requests = nullptr;
}

// Loads the tracking blocklist into vector
void trafficManager::blocklistLoader() {
  string blocklist;
  cout << "Enter file name of your DNS blocklist including the extension: "
       << endl;
  cin >> blocklist;
  std::ifstream file(blocklist);

  // Force a valid input
  while (!file) {
    std::cout << "Failed to open: " << blocklist << std::endl;
    cout << "Enter a valid blocklist file path: ";
    file.clear();
    blocklist = "";
    cin >> blocklist;
    file.open(blocklist);
  }

  // Load the blocklist into a vector
  string currentLine;
  while (getline(file, currentLine)) {
    if (currentLine.empty() == 0 && currentLine[0] != '#') {
      blocklistVector.push_back(currentLine);
    }
  }
  if (blocklistVector.empty()) {
    cout << "No data message: Blocklist is empty.\n";
  }
}

// Loads the log file into a vector
void trafficManager::logLoader() {
  string traffic_log;
  cout << "Enter the file name of your DNS log including the extension: "
       << endl;
  cin >> traffic_log;
  std::ifstream file(traffic_log);

  // Force a valid input
  while (!file) {
    cout << "Failed to open: " << traffic_log << endl;
    file.clear();
    traffic_log = "";
    cout << "Enter a valid traffic log file path: ";
    cin >> traffic_log;
    file.open(traffic_log);
  }

  string currentLine;
  while (getline(file, currentLine)) {
    // Add current line to the vector as long as its not empty
    if (!currentLine.empty()) {
      LogLines.push_back(currentLine);
    }
  }
  if (LogLines.empty()) {
    cout << "No data message: Log file is empty.\n";
  }
}

// Parse the raw log lines into a dynamically allocated array of base class
// pointers to network requests Parse the raw log lines into a dynamically
// allocated array of base class pointers to network requests
void trafficManager::networkParser() {
  map<string, int> domainCounts;
  map<string, string> timestamps;

  // Loop through the raw lines we loaded in logLoader
  for (size_t j = 0; j < LogLines.size(); j++) {
    string currentLine = LogLines[j];

    // Isolate the timestamp and domain
    size_t firstPipe = currentLine.find('|');

    // Skip the line for wrong formatting
    if (firstPipe == string::npos || firstPipe == 0) {
      continue;
    }
    string timestamp = currentLine.substr(0, firstPipe - 1);

    size_t secondPipe = currentLine.find('|', firstPipe + 1);
    size_t lineLength = currentLine.length();

    // Skip the line for wrong formatting
    if (secondPipe == string::npos || secondPipe + 2 >= lineLength) {
      continue;
    }
    string domain = currentLine.substr(secondPipe + 2);

    // Map handles the unique checking and frequency counting automatically
    domainCounts[domain]++;
    timestamps[domain] = timestamp;
  }

  // Construct q dynamic array of base class pointers
  count = domainCounts.size();
  requests = new networkRequest *[count];

  int i = 0;
  for (auto const &pair : domainCounts) {
    string domain = pair.first;
    int requestCount = pair.second;
    string timestamp = timestamps[domain];

    // Make the class objects based on the rule
    vector<string> trackerKeywords = {
        "telemetry", "metrics", "analytics", "tracker",     "tracking",
        "beacon",    "pixel",   "adservice", "doubleclick", "crashlytics"};

    bool isTracker = false;
    // Classify
    for (size_t k = 0; k < trackerKeywords.size(); k++) {
      if (domain.find(trackerKeywords[k]) != string::npos) {
        isTracker = true;
        break;
      }
    }

    // Creating either telemetry or standard based on findings
    if (isTracker) {
      requests[i] = new telemetryRequest(domain, timestamp, requestCount);
    } else {
      requests[i] = new standardRequest(domain, timestamp, requestCount);
    }
    i++;
  }
}

// Cross-reference log against the blocklist
void trafficManager::crossReference() {
  // Check if the domain is in the blocklist
  for (int i = 0; i < count; i++) {
    for (size_t j = 0; j < blocklistVector.size(); j++) {
      if (requests[i]->getDomain() == blocklistVector[j]) {
        requests[i]->flagAsBlocked();
        break;
      }
    }
    // Before restarting the loop also calculate threat score
    requests[i]->calculateThreatScore();
  }
}

// Rank the threats
void trafficManager::rankThreat() {
  // Sort q with custom rule
  // The highest threat scores will come first q[0]
  std::sort(requests, requests + count,
            [](networkRequest *a, networkRequest *b) {
              return a->getThreatScore() > b->getThreatScore();
            });
}

// This will be called to append current object domain to the blocklist they
// provide
void trafficManager::appendDomain(std::string &blocklist,
                                  const std::string &domain) {
  std::ofstream file(blocklist, std::ios::app);

  while (!file) {
    cout << "Failed to open: " << blocklist << endl;
    file.clear();
    blocklist = "";
    cout << "Enter a valid blocklist file path: ";
    cin >> blocklist;
    file.open(blocklist);
  }

  if (!needsNewLine(blocklist)) {
    file << domain << '\n';
  } else {
    file << '\n' << domain << '\n';
  }
  file.close();
  cout << domain << " has been appended to: " << blocklist << '\n' << endl;
}

// Check if the blocklist already has a newline at EOF
// If new line is needed returns true
bool trafficManager::needsNewLine(const std::string &blocklist) {
  std::ifstream file(blocklist);
  if (!file) {
    cout << "Failed to open: " << blocklist;
    return false;
  }
  char ch;
  char lastChar = '\n';
  while (file.get(ch)) {
    lastChar = ch;
  }
  return lastChar != '\n';
}

// Routing the user to their chosen program
void trafficManager::userChoice(int programChoice) {
  switch (programChoice) {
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
    cout << "Invalid menu choice.\n";
    break;
  }
}

void trafficManager::displayThreats(const std::string &level1,
                                    const std::string &level2,
                                    const std::string &headerPrefix,
                                    const std::string &headerSuffix,
                                    bool allowActions) {
  string actionChoice;
  int threatCount;

  cout << "How many threats would you like to view? ";

  // Force valid input
  while (!(cin >> threatCount) || threatCount < 1) {
    cout << "Please enter a valid number: ";
    cin.clear();
    cin.ignore(1000, '\n');
  }

  // Count how many matching threats exist
  int actualAvailable = 0;
  for (int i = 0; i < count; i++) {
    if (requests[i]->getThreatLevel() == level1 ||
        (!level2.empty() && requests[i]->getThreatLevel() == level2)) {
      actualAvailable++;
    }
  }

  if (actualAvailable == 0) {
    cout << "No requests found in this category \n\n";
    return;
  }

  // Shrink the threat count if asked for too many
  if (threatCount > actualAvailable) {
    threatCount = actualAvailable;
  }

  // Printing the summary
  if (headerSuffix.empty()) {
    cout << "\n--- " << headerPrefix << " ---\n" << endl;
  } else {
    cout << "\n--- " << headerPrefix << threatCount << headerSuffix << " ---\n"
         << endl;
  }

  // To show properly how many threats have been displayed so far
  int displayed = 0;
  for (int i = 0; displayed < threatCount && i < count; i++) {
    if (requests[i]->getThreatLevel() != level1 &&
        (level2.empty() || requests[i]->getThreatLevel() != level2)) {
      continue;
    }
    displayed++;
    cout << "Threat " << displayed << '/' << threatCount << ": "
         << requests[i]->getDomain() << '\n'
         << "Threat: " << requests[i]->getThreatLevel()
         << " | Ping Count: " << requests[i]->getRequestCount() << '\n';

    if (!allowActions) {
      cout << endl;
      continue;
    }

    cout << "Action: [A]ppend to Blocklist | [S]kip | [Q]uit Review:\n" << endl;

    while (true) {
      cin >> actionChoice;
      if (actionChoice == "A" || actionChoice == "a" || actionChoice == "S" ||
          actionChoice == "s" || actionChoice == "Q" || actionChoice == "q") {
        break;
      }
      cout << "Enter a valid option: A(Append) // S(Skip) // Q(Quit)\n";
    }

    if (actionChoice == "A" || actionChoice == "a") {
      if (requests[i]->getIsBlocked()) {
        cout << requests[i]->getDomain() << " is already on the blocklist.\n"
             << endl;
      } else {
        string blocklistFile;
        cout << "Which file would you like to add the rule to? ";
        cin >> blocklistFile;
        appendDomain(blocklistFile, requests[i]->getDomain());
        requests[i]->flagAsBlocked();
      }
    } else if (actionChoice == "S" || actionChoice == "s") {
      cout << "The domain: " << requests[i]->getDomain()
           << " has been skipped.\n"
           << endl;
    } else if (actionChoice == "Q" || actionChoice == "q") {
      cout << "Exiting review...\n" << endl;
      return;
    }
  }
}

// Review statistics of any objects marked as telemetry
void trafficManager::reviewTelemetryThreats() {
  displayThreats("CRITICAL", "TRACKER", "TELEMETRY THREAT REVIEW ",
                 " WORST OFFENDER(S)", true);
}

// Review statistics of any objects marked unknown
void trafficManager::reviewUnknownThreats() {
  displayThreats("UNKNOWN", "", "THREAT REVIEW ", " WORST UNKNOWN OFFENDER(S)",
                 true);
}

// Only prints the statistics for threats marked blocked
void trafficManager::reviewBlockedThreats() {
  displayThreats("BLOCKED", "", "BLOCKED REQUESTS", "", false);
}

// Review objects marked safe
void trafficManager::reviewSafeRequests() {
  displayThreats("SAFE", "", "SAFE REQUESTS", "", true);
}

// Free Memory
trafficManager::~trafficManager() {
  // Delete individual objects then the array
  for (int i = 0; i < count; i++) {
    delete requests[i];
  }
  delete[] requests;
}

// Copy Constructor Implementation
trafficManager::trafficManager(const trafficManager &other) {
  count = other.count;
  blocklistVector = other.blocklistVector;
  LogLines = other.LogLines;

  requests = new networkRequest *[count];
  for (int i = 0; i < count; i++) {
    // Make the object types
    vector<string> trackerKeywords = {
        "telemetry", "metrics", "analytics", "tracker",     "tracking",
        "beacon",    "pixel",   "adservice", "doubleclick", "crashlytics"};

    bool isTracker = false;
    for (size_t k = 0; k < trackerKeywords.size(); k++) {
      if (other.requests[i]->getDomain().find(trackerKeywords[k]) !=
          string::npos) {
        isTracker = true;
        break;
      }
    }

    if (isTracker) {
      requests[i] = new telemetryRequest(other.requests[i]->getDomain(),
                                         other.requests[i]->getTimestamp(),
                                         other.requests[i]->getRequestCount());
    } else {
      requests[i] = new standardRequest(other.requests[i]->getDomain(),
                                        other.requests[i]->getTimestamp(),
                                        other.requests[i]->getRequestCount());
    }

    if (other.requests[i]->getIsBlocked()) {
      requests[i]->flagAsBlocked();
    }
    requests[i]->calculateThreatScore();
  }
}

// Overloaded assignment operator
trafficManager &trafficManager::operator=(const trafficManager &other) {
  if (this == &other) {
    return *this;
  }
  // Clean up the old memory first
  for (int i = 0; i < count; i++) {
    delete requests[i];
  }
  delete[] requests;
  // Copy the new memory
  count = other.count;
  blocklistVector = other.blocklistVector;
  LogLines = other.LogLines;

  requests = new networkRequest *[count];
  for (int i = 0; i < count; i++) {
    vector<string> trackerKeywords = {
        "telemetry", "metrics", "analytics", "tracker",     "tracking",
        "beacon",    "pixel",   "adservice", "doubleclick", "crashlytics"};

    bool isTracker = false;
    for (size_t k = 0; k < trackerKeywords.size(); k++) {
      if (other.requests[i]->getDomain().find(trackerKeywords[k]) !=
          string::npos) {
        isTracker = true;
        break;
      }
    }
    if (isTracker) {
      requests[i] = new telemetryRequest(other.requests[i]->getDomain(),
                                         other.requests[i]->getTimestamp(),
                                         other.requests[i]->getRequestCount());
    } else {
      requests[i] = new standardRequest(other.requests[i]->getDomain(),
                                        other.requests[i]->getTimestamp(),
                                        other.requests[i]->getRequestCount());
    }

    if (other.requests[i]->getIsBlocked()) {
      requests[i]->flagAsBlocked();
    }
    requests[i]->calculateThreatScore();
  }
  return *this;
}
