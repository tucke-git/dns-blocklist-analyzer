#include "networkRequest.h"
using namespace std;

networkRequest::networkRequest() : domain(""), timestamp(""), requestCount(0), threatScore(0), isBlocked(false)
{
    level = SAFE;
}

networkRequest::networkRequest(string domain, string timestamp, int requestCount)
    : domain(domain), timestamp(timestamp), requestCount(requestCount), threatScore(0), isBlocked(false)
{
    level = SAFE;
}

networkRequest::~networkRequest() {}

int networkRequest::getRequestCount() const { return requestCount; }

string networkRequest::getTimestamp() const { return timestamp; }

string networkRequest::getDomain() const { return domain; }

int networkRequest::getThreatScore() const { return threatScore; }

bool networkRequest::getIsBlocked() const { return isBlocked; }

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

networkRequest::threatLevel networkRequest::getThreatEnum() const { return level; }
