#ifndef STANDARDREQUEST_H
#define STANDARDREQUEST_H

#include "networkRequest.h"

// Derived Class
class standardRequest : public networkRequest
{
  public:
    // Default constructor; takes no parameters and returns nothing
    standardRequest();

    // Parameterized constructor; initializes domain, timestamp, and requestCount
    standardRequest(std::string domain, std::string timestamp, int requestCount);

    // Calculates threat score for standard traffic; takes no parameters and
    // returns integer threatScore
    int calculateThreatScore() override;

    // Virtual destructor; takes no parameters and returns nothing
    ~standardRequest() override;

    // Returns a deep copy of this standardRequest
    std::unique_ptr<networkRequest> clone() const override;
};

#endif
