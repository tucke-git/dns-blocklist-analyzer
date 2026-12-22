#include "trafficManager.h"
#include <iostream>
#include <limits>

int main()
{
    trafficManager analyzer;
    bool dataLoaded = false;

    while (true)
    {
        // Get users choice and send to the proper function by passing as a parameter
        // to userChoice
        int programChoice;
        std::cout << '\n' << "--- DNS Blocklist Analyzer ---" << '\n';
        std::cout << "What would you like to do today:" << '\n'
                  << "1) View Telemetry Threats" << '\n'
                  << "2) View Unknown Threats" << '\n'
                  << "3) View Blocked Threats" << '\n'
                  << "4) View Safe Requests" << '\n'
                  << "5) Quit the Program" << '\n'
                  << "6) Help" << '\n'
                  << "Enter Your Choice: " << std::endl;
        int maxRetries = 3;
        int retries = 0;
        bool validInput = false;
        while (retries < maxRetries)
        {
            if (std::cin >> programChoice && programChoice >= 1 && programChoice <= 6)
            {
                validInput = true;
                break; // Valid input
            }
            // Distinguish a true end-of-input from a bad entry
            if (std::cin.eof())
            {
                std::cout << "\nNo more input available. Exiting." << std::endl;
                return 1;
            }
            std::cout << "Enter a valid choice (1, 2, 3, 4, 5, 6): ";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n'); // Skip entire line
            retries++;
        }
        if (!validInput)
        {
            std::cout << "Too many invalid attempts. Exiting." << std::endl;
            return 1;
        }
        // Show help menu
        if (programChoice == 6)
        {
            std::cout << "\n--- DNS Blocklist Analyzer ---\n"
                      << "This program compares a DNS blocklist against your network traffic log.\n"
                      << "It cross-references the two to find which domains were blocked,\n"
                      << "which threats are categorized as telemetry, and which requests went through safely.\n"
                      << "Use the options above to explore the results and uncover real data about\n"
                      << "your network's traffic patterns and potential threats." << std::endl;
            continue;
        }

        // Exit program before loading anything into the memory
        if (programChoice == 5)
        {
            std::cout << "Program Ended" << std::endl;
            return 0;
        }

        // Load and analyze files once, then reuse results across menu choices
        if (!dataLoaded)
        {
            if (!analyzer.blocklistLoader())
            {
                return 1;
            }
            if (!analyzer.logLoader())
            {
                return 1;
            }
            analyzer.networkParser();
            analyzer.crossReference();
            analyzer.rankThreat();
            dataLoaded = true;
        }
        analyzer.userChoice(programChoice);
    }

    return 0;
}
