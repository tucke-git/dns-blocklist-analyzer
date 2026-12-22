#include "networkRequest.h"
using namespace std;

// Default Constructor
networkRequest::networkRequest() : domain(""), timestamp(""), requestCount(0), threatScore(0), isBlocked(false)
{
    level = SAFE;
}

// Constructor with parameters which initializes every variable
networkRequest::networkRequest(string domain, string timestamp, int requestCount)
    : domain(domain), timestamp(timestamp), requestCount(requestCount), threatScore(0), isBlocked(false)
{
    level = SAFE;
}

// Base class destructor
networkRequest::~networkRequest() {}

// All Getter Functions
int networkRequest::getRequestCount() const { return requestCount; }

string networkRequest::getTimestamp() const { return timestamp; }

string networkRequest::getDomain() const { return domain; }

int networkRequest::getThreatScore() const { return threatScore; }

bool networkRequest::getIsBlocked() const { return isBlocked; }

// Uses ENUM and returns it as a string to be used in cout
string networkRequest::getThreatLevel() const
{
    switch (this->level)
    {
    case SAFE:
        return "SAFE";
    case UNKNOWN:
        return "UNKNOWN";
    case CRITICAL:
        return "CRITICAL";
    case TRACKER:
        return "TRACKER";
    case BLOCKED:
        return "BLOCKED";
    default:
        return "UNKNOWN";
    }
}

// Return the threatLevel as Enum type
networkRequest::threatLevel networkRequest::getThreatEnum() const { return level; }
