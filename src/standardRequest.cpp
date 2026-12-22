#include "standardRequest.h"
#include "networkRequest.h"
#include <algorithm>
using namespace std;

constexpr int MAX_REQUEST_COUNT = 100000;
constexpr int UNKNOWN_THREAT_MULTIPLIER = 15;
constexpr int SUSPICIOUS_STRUCTURE_BONUS = 300;
constexpr int SAFE_POINTS_PER_REQUEST = 1;

standardRequest::standardRequest() {}

standardRequest::standardRequest(string domain, string timestamp, int requestCount)
    : networkRequest(domain, timestamp, requestCount)
{
}

standardRequest::~standardRequest() {}

std::unique_ptr<networkRequest> standardRequest::clone() const { return std::make_unique<standardRequest>(*this); }

int standardRequest::calculateThreatScore()
{
    if (this->getIsBlocked())
    {
        this->level = BLOCKED;
        this->threatScore = 0;
        return this->threatScore;
    }

    // Cap count to avoid int overflow
    int cappedCount = min(this->requestCount, MAX_REQUEST_COUNT);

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
    else
    {
        this->level = SAFE;
        this->threatScore = cappedCount * SAFE_POINTS_PER_REQUEST;
    }
    return this->threatScore;
}
