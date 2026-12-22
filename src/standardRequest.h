#ifndef STANDARDREQUEST_H
#define STANDARDREQUEST_H

#include "networkRequest.h"

class standardRequest : public networkRequest
{
  public:
    standardRequest();
    standardRequest(std::string domain, std::string timestamp, int requestCount);
    int calculateThreatScore() override;
    ~standardRequest() override;
    std::unique_ptr<networkRequest> clone() const override;
};

#endif
