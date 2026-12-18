#ifndef TELEMETRYREQUEST_H
#define TELEMETRYREQUEST_H

#include "networkRequest.h"

// Derived class
class telemetryRequest : public networkRequest {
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

  // Returns the number of pings recorded for this domain; takes no parameters
  virtual int getRequestCount() const;

  // Returns the timestamp of the request; takes no parameters
  virtual std::string getTimestamp() const;

  // Returns the domain name string; takes no parameters
  virtual std::string getDomain() const;

  // Returns the calculated threatScore; takes no parameters
  virtual int getThreatScore() const;

  // Returns true if the domain is blocked, false otherwise; takes no parameters
  virtual bool getIsBlocked() const;
};

#endif
