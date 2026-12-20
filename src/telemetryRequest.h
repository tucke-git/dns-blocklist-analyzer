#ifndef TELEMETRYREQUEST_H
#define TELEMETRYREQUEST_H

#include "networkRequest.h"

// Derived class
class telemetryRequest : public networkRequest
{
  public:
    // Default constructor; takes no parameters and returns nothing
    telemetryRequest();

    // Parameterized constructor; initializes domain, timestamp and requestCount,
    // returns nothing
    telemetryRequest(std::string domain, std::string timestamp, int requestCount);

    // Calculates weighted threatScore for telemetry traffic; takes no parameters
    // and returns integer threatScore
    virtual int calculateThreatScore();

    // Virtual destructor; takes no parameters and returns nothing
    virtual ~telemetryRequest();

    // Create the logic to copy
};

#endif
