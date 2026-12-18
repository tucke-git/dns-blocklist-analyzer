#include "standardRequest.h"
#include "networkRequest.h"
using namespace std;

// Default Constructor
standardRequest::standardRequest() {}

standardRequest::standardRequest(string domain, string timestamp,
                                 int requestCount)
    : networkRequest(domain, timestamp, requestCount) {}

standardRequest::~standardRequest() {}

int standardRequest::getRequestCount() const { return requestCount; }

std::string standardRequest::getTimestamp() const { return timestamp; }

std::string standardRequest::getDomain() const { return domain; }

int standardRequest::calculateThreatScore() {
  if (this->getIsBlocked()) {
    this->level = BLOCKED;
    this->threatScore = 0;
    return this->threatScore;
  }
  // Checking for suspicious domains
  bool suspiciousStructure = (this->domain.length() > 45 ||
                              this->domain.find(".xyz") != string::npos ||
                              this->domain.find(".top") != string::npos ||
                              this->domain.find(".tk") != string::npos);

  if (this->requestCount > 50 || suspiciousStructure) {
    this->level = UNKNOWN;
    this->threatScore = this->requestCount * 15;
    if (suspiciousStructure) {
      this->threatScore += 300;
    }
  }
  // 1 Pt per safe ping
  else {
    this->level = SAFE;
    this->threatScore = this->requestCount;
  }
  return this->threatScore;
}
int standardRequest::getThreatScore() const { return threatScore; }
bool standardRequest::getIsBlocked() const { return isBlocked; }
