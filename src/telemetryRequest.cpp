#include "telemetryRequest.h"
#include "networkRequest.h"

using namespace std;

telemetryRequest::telemetryRequest() {}

telemetryRequest::telemetryRequest(string domain, string timestamp,
                                   int requestCount)
    : networkRequest(domain, timestamp, requestCount) {}

telemetryRequest::~telemetryRequest() {}

int telemetryRequest::calculateThreatScore() {
  if (this->getIsBlocked()) {
    this->level = BLOCKED;
    this->threatScore = 0;
    return this->threatScore;
  }

  int classifyPing = 50;
  if (domain.find("telemetry") != string::npos ||
      domain.find("beacon") != string::npos ||
      domain.find("crashlytics") != string::npos) {
    classifyPing = 80;
  }
  this->threatScore = this->requestCount * classifyPing;

  // Unusually long domains often indicate telemetry
  if (this->domain.length() > 40) {
    this->threatScore += 300;
  }

  if (this->threatScore >= 2500) {
    this->level = CRITICAL;
  } else {
    this->level = TRACKER;
  }
  return this->threatScore;
}

int telemetryRequest::getRequestCount() const { return requestCount; }

string telemetryRequest::getTimestamp() const { return timestamp; }

string telemetryRequest::getDomain() const { return domain; }

int telemetryRequest::getThreatScore() const { return threatScore; }

bool telemetryRequest::getIsBlocked() const { return isBlocked; }
