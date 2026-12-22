#ifndef NETWORKREQUEST_H
#define NETWORKREQUEST_H

#include <iostream>
#include <memory>
#include <string>

class networkRequest
{
  public:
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
    networkRequest();
    networkRequest(std::string domain, std::string timestamp, int requestCount);

    bool flagAsBlocked() { return isBlocked = true; }
    virtual int calculateThreatScore() = 0;
    virtual ~networkRequest();

    // Deep copy wrapped in a unique_ptr
    virtual std::unique_ptr<networkRequest> clone() const = 0;

    virtual int getRequestCount() const;
    virtual std::string getTimestamp() const;
    virtual std::string getDomain() const;
    virtual int getThreatScore() const;
    virtual bool getIsBlocked() const;
    virtual std::string getThreatLevel() const;
    threatLevel getThreatEnum() const;

    bool operator==(const networkRequest &other) const { return this->domain == other.domain; }

    friend std::ostream &operator<<(std::ostream &os, const networkRequest &req)
    {
        os << req.domain << " | Pings: " << req.requestCount;
        return os;
    }
};
#endif
