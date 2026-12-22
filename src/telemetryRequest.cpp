#include "telemetryRequest.h"
#include "networkRequest.h"
#include <algorithm>

using namespace std;

constexpr int MAX_REQUEST_COUNT = 100000;
constexpr int BASE_TELEMETRY_PING_SCORE = 50;
constexpr int HIGH_RISK_TELEMETRY_PING_SCORE = 80;
constexpr int LONG_DOMAIN_BONUS = 300;
constexpr int CRITICAL_THRESHOLD = 2500;

telemetryRequest::telemetryRequest() {}

telemetryRequest::telemetryRequest(string domain, string timestamp, int requestCount)
    : networkRequest(domain, timestamp, requestCount)
{
}

telemetryRequest::~telemetryRequest() {}

std::unique_ptr<networkRequest> telemetryRequest::clone() const { return std::make_unique<telemetryRequest>(*this); }

int telemetryRequest::calculateThreatScore()
{
    if (this->getIsBlocked())
    {
        this->level = BLOCKED;
        this->threatScore = 0;
        return this->threatScore;
    }

    // Cap count to avoid int overflow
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
