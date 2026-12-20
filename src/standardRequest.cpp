#include "standardRequest.h"
#include "networkRequest.h"
#include <algorithm>
using namespace std;

// Threat score calculation constants
constexpr int MAX_REQUEST_COUNT = 100000;       // Clamp to prevent integer overflow
constexpr int UNKNOWN_THREAT_MULTIPLIER = 15;   // Points per request for unknown threats
constexpr int SUSPICIOUS_STRUCTURE_BONUS = 300; // Bonus for suspicious domain structure
constexpr int SAFE_POINTS_PER_REQUEST = 1;      // Points per request for safe domains

// Default Constructor
standardRequest::standardRequest()
{
}

standardRequest::standardRequest(string domain, string timestamp, int requestCount)
    : networkRequest(domain, timestamp, requestCount)
{
}

standardRequest::~standardRequest()
{
}

int standardRequest::getRequestCount() const
{
    return requestCount;
}

std::string standardRequest::getTimestamp() const
{
    return timestamp;
}

std::string standardRequest::getDomain() const
{
    return domain;
}

int standardRequest::calculateThreatScore()
{
    if (this->getIsBlocked())
    {
        this->level = BLOCKED;
        this->threatScore = 0;
        return this->threatScore;
    }

    // Clamp request count to prevent integer overflow during multiplication
    int cappedCount = min(this->requestCount, MAX_REQUEST_COUNT);

    // Checking for suspicious domains
    bool suspiciousStructure = (this->domain.length() > 45 || this->domain.find(".xyz") != string::npos ||
                                this->domain.find(".top") != string::npos || this->domain.find(".tk") != string::npos);

    if (cappedCount > 50 || suspiciousStructure)
    {
        this->level = UNKNOWN;
        this->threatScore = cappedCount * UNKNOWN_THREAT_MULTIPLIER;
        if (suspiciousStructure)
        {
            this->threatScore += SUSPICIOUS_STRUCTURE_BONUS;
        }
    }
    // 1 Pt per safe ping
    else
    {
        this->level = SAFE;
        this->threatScore = cappedCount * SAFE_POINTS_PER_REQUEST;
    }
    return this->threatScore;
}
int standardRequest::getThreatScore() const
{
    return threatScore;
}
bool standardRequest::getIsBlocked() const
{
    return isBlocked;
}
