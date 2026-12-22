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
    std::vector<std::unique_ptr<networkRequest>> requests;

  public:
    trafficManager() = default;
    trafficManager(const trafficManager &other);
    trafficManager &operator=(const trafficManager &other);
    trafficManager(trafficManager &&other) noexcept = default;
    trafficManager &operator=(trafficManager &&other) noexcept = default;

    // Prompts for and loads the blocklist file; returns false if opening fails after retries
    bool blocklistLoader();

    // Prompts for and validates the log file path; returns false if opening fails after retries
    bool logLoader();

    void networkParser();
    void crossReference();
    void rankThreat();
    void userChoice(int programChoice);
    void appendDomain(const std::string &domain);

    // Returns true if the file is non-empty and does not end with '\n'
    bool needsNewLine(const std::string &blocklist);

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
