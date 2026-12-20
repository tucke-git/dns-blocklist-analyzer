#ifndef TRAFFICMANAGER_H
#define TRAFFICMANAGER_H

#include "networkRequest.h"
#include "standardRequest.h"
#include "telemetryRequest.h"
#include <fstream>
#include <map>
#include <string>
#include <vector>

class trafficManager
{
  private:
    std::vector<std::string> blocklistVector;
    std::vector<std::string> LogLines;
    std::string blocklistFile;
    int count = 0;
    // Dynamic array of base class pointers to networkRequest objects
    networkRequest **requests = nullptr;

  public:
    // Default constructor; intitializes empty log state, takes no parameters
    trafficManager();

    // Copy constructor; deep-copies dynamic request array from another
    // trafficManager, returns nothing
    trafficManager(const trafficManager &other);

    // Overloaded assignment operator; deep-copies another trafficManager safely,
    // returns *this reference
    trafficManager &operator=(const trafficManager &other);

    // Prompts for and reads the DNS blocklist file into blocklistVector; returns
    // true on success, false if the file could not be opened after all retries
    bool blocklistLoader();

    // Prompts for and reads the DNS traffic log file into LogLines; returns
    // true on success, false if the file could not be opened after all retries
    bool logLoader();

    // Parses raw log lines and allocates polymorphic request objects into array
    // q; takes no parameters and returns nothing
    void networkParser();

    // Flags requests matching blocklistVector and computes threat scores; takes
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

    // Destructor frees all dynamically allocated request objects and array q,
    // takes no parameters and returns nothing
    ~trafficManager();

  private:
    void reviewTelemetryThreats();
    void reviewUnknownThreats();
    void reviewBlockedThreats();
    void reviewSafeRequests();
    void displayThreats(const std::string &level1, const std::string &level2, const std::string &headerPrefix,
                        const std::string &headerSuffix, bool allowActions);

    // Allocates a deep copy of a single networkRequest and returns the new pointer; takes const reference to source
    // request, returns networkRequest pointer
    networkRequest *copyRequest(const networkRequest &other);
};

#endif
