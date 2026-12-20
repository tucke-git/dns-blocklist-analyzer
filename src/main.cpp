#include "trafficManager.h"
#include <iostream>

using namespace std;

int main()
{
    // Get users choice and send to the proper function by passing as a parameter
    // to userChoice
    int programChoice;
    cout << '\n' << "--- DNS Blocklist Analyzer ---" << '\n';
    cout << "What would you like to do today:" << '\n'
         << "1) View Telemetry Threats" << '\n'
         << "2) View Unknown Threats" << '\n'
         << "3) View Blocked Threats" << '\n'
         << "4) View Safe Requests" << '\n'
         << "5) Quit the Program" << '\n'
         << "Enter Your Choice: " << endl;
    int maxRetries = 3;
    int retries = 0;
    while (retries < maxRetries)
    {
        if (cin >> programChoice && programChoice >= 1 && programChoice <= 5)
        {
            break; // Valid input
        }
        cout << "Enter a valid choice (1, 2, 3, 4, 5): ";
        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n'); // Skip entire line
        retries++;
    }
    if (retries == maxRetries)
    {
        cout << "Too many invalid attempts. Exiting.\n";
        return 1;
    }
    // Exit program before loading anything into the memory
    if (programChoice == 5)
    {
        cout << "Program Ended" << endl;
        return 0;
    }

    // Main function order
    trafficManager analyzer;
    analyzer.blocklistLoader();
    analyzer.logLoader();
    analyzer.networkParser();
    analyzer.crossReference();
    analyzer.rankThreat();
    analyzer.userChoice(programChoice);

    return 0;
}
