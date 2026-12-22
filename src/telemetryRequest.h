#ifndef TELEMETRYREQUEST_H
#define TELEMETRYREQUEST_H

#include "networkRequest.h"

class telemetryRequest : public networkRequest
{
  public:
    telemetryRequest();
    telemetryRequest(std::string domain, std::string timestamp, int requestCount);
    int calculateThreatScore() override;
    ~telemetryRequest() override;
    std::unique_ptr<networkRequest> clone() const override;
};

#endif
