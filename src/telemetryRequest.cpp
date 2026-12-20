#include "telemetryRequest.h"
#include "networkRequest.h"
#include <algorithm>

using namespace std;

// Threat score calculation constants
constexpr int MAX_REQUEST_COUNT = 100000;          // Clamp to prevent integer overflow
constexpr int BASE_TELEMETRY_PING_SCORE = 50;      // Points per request for telemetry domains
constexpr int HIGH_RISK_TELEMETRY_PING_SCORE = 80; // Points per request for high-risk keywords
constexpr int LONG_DOMAIN_BONUS = 300;             // Bonus for unusually long domains
constexpr int CRITICAL_THRESHOLD = 2500;           // Score threshold for critical classification

telemetryRequest::telemetryRequest()
{
}

telemetryRequest::telemetryRequest(string domain, string timestamp, int requestCount)
    : networkRequest(domain, timestamp, requestCount)
{
}

telemetryRequest::~telemetryRequest()
{
}

int telemetryRequest::calculateThreatScore()
{
    if (this->getIsBlocked())
    {
        this->level = BLOCKED;
        this->threatScore = 0;
        return this->threatScore;
    }

    // Clamp request count to prevent integer overflow during multiplication
    int cappedCount = min(this->requestCount, MAX_REQUEST_COUNT);

    int classifyPing = BASE_TELEMETRY_PING_SCORE;
    if (domain.find("telemetry") != string::npos || domain.find("beacon") != string::npos ||
        domain.find("crashlytics") != string::npos)
    {
        classifyPing = HIGH_RISK_TELEMETRY_PING_SCORE;
    }
    this->threatScore = cappedCount * classifyPing;

    // Unusually long domains often indicate telemetry
    if (this->domain.length() > 40)
    {
        this->threatScore += LONG_DOMAIN_BONUS;
    }

    if (this->threatScore >= CRITICAL_THRESHOLD)
    {
        this->level = CRITICAL;
    }
    else
    {
        this->level = TRACKER;
    }
    return this->threatScore;
}

int telemetryRequest::getRequestCount() const
{
    return requestCount;
}

string telemetryRequest::getTimestamp() const
{
    return timestamp;
}

string telemetryRequest::getDomain() const
{
    return domain;
}

int telemetryRequest::getThreatScore() const
{
    return threatScore;
}

bool telemetryRequest::getIsBlocked() const
{
    return isBlocked;
}
