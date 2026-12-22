#ifndef NETWORKREQUEST_H
#define NETWORKREQUEST_H

#include <iostream>
#include <memory>
#include <string>

// Base Class
class networkRequest
{
  public:
    // Enum to classify the parsed requests
    enum threatLevel
    {
        SAFE,
        BLOCKED,
        UNKNOWN,
        TRACKER,
        CRITICAL
    };

  protected:
    std::string domain;
    std::string timestamp;
    int requestCount;
    int threatScore;
    bool isBlocked = false;
    threatLevel level;

  public:
    // Default constructor
    networkRequest();

    // Parameteriuzed constructor initializes all member variables only takess in
    // domain timestamp and requestCount
    networkRequest(std::string domain, std::string timestamp, int requestCount);

    // Marks the request as blocked takes in no parameters returns true
    bool flagAsBlocked() { return isBlocked = true; }

    // Pure virtual function to compute threat score; takes in no parameters and
    // returns integer threatScore
    virtual int calculateThreatScore() = 0;

    // Virtual destructor; takes no parameters and returns nothing
    virtual ~networkRequest();

    // Returns a deep copy of the derived request object wrapped in a unique_ptr
    virtual std::unique_ptr<networkRequest> clone() const = 0;

    // Returns the number of pings recorded for this domain; takes no parameters
    virtual int getRequestCount() const;

    // Returns the timestamp of the request; takes no parameters
    virtual std::string getTimestamp() const;

    // Returns the domain name string; takes no parameters
    virtual std::string getDomain() const;

    // Returns the calculated threat score; takes no parameters
    virtual int getThreatScore() const;

    // Returns true if the domain is on the blocklist, false otherwise
    virtual bool getIsBlocked() const;

    // Returns the threat classification level as a string; takes no parameters
    virtual std::string getThreatLevel() const;

    // Compares two networkRequest objects by domain name; takes another request
    // and returns bool
    bool operator==(const networkRequest &other) const { return this->domain == other.domain; }

    // Formats and prints domain and ping count to an output stream; take stream
    // and request, returns stream
    friend std::ostream &operator<<(std::ostream &os, const networkRequest &req)
    {
        os << req.domain << " | Pings: " << req.requestCount;
        return os;
    }
    threatLevel getThreatEnum() const;
};
#endif
