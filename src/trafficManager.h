#ifndef TRAFFICMANAGER_H
#define TRAFFICMANAGER_H

#include "networkRequest.h"
#include "standardRequest.h"
#include "telemetryRequest.h"
#include <fstream>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

class trafficManager
{
  private:
    std::unordered_set<std::string> blocklistSet;
    std::string logFile;
    std::string blocklistFile;
    // Owning vector of smart pointers to polymorphic networkRequest objects
    std::vector<std::unique_ptr<networkRequest>> requests;

  public:
    // Default constructor; initializes empty log state, takes no parameters
    trafficManager() = default;

    // Copy constructor; deep-copies requests vector from another trafficManager
    trafficManager(const trafficManager &other);

    // Copy assignment operator; deep-copies another trafficManager safely,
    // returns *this reference
    trafficManager &operator=(const trafficManager &other);

    // Move constructor and move assignment operator (defaulted because unique_ptr is movable)
    trafficManager(trafficManager &&other) noexcept = default;
    trafficManager &operator=(trafficManager &&other) noexcept = default;

    // Prompts for and reads the DNS blocklist file into blocklistSet; returns
    // true on success, false if the file could not be opened after all retries
    bool blocklistLoader();

    // Prompts for and validates the DNS traffic log file path; returns
    // true on success, false if the file could not be opened after all retries
    bool logLoader();

    // Streams logFile line-by-line and allocates polymorphic request objects into
    // requests; takes no parameters and returns nothing
    void networkParser();

    // Flags requests matching blocklistSet and computes threat scores; takes
    // no parameters and returns nothing
    void crossReference();

    // Sorts the dynamic request array in descending order of threat score; takes
    // no parameters and returns nothing
    void rankThreat();

    // Dispatches execution to the appropriate review mode; takes integer
    // programChoice and returns nothing
    void userChoice(int programChoice);

    // Appends a flagged domain to the stored blocklist file; takes domain string,
    // returns nothing
    void appendDomain(const std::string &domain);

    // Checks whether a file lacks a trailing newline at EOF; takes files path and
    // returns bool
    bool needsNewLine(const std::string &blocklist);

    // Destructor; unique_ptr and std::vector automatically free all memory
    ~trafficManager() = default;

  private:
    void reviewTelemetryThreats();
    void reviewUnknownThreats();
    void reviewBlockedThreats();
    void reviewSafeRequests();
    void displayThreats(const networkRequest::threatLevel &level1, const networkRequest::threatLevel &level2,
                        const std::string &headerPrefix, const std::string &headerSuffix, bool allowActions);
};

#endif
