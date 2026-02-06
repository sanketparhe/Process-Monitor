#include "ProcessScanner.h"
#include <iostream>

int main() {
    ProcessScanner scanner("suspicious.txt");

    std::cout << "Scanning running processes...\n\n";
    scanner.scanRunningProcesses();

    std::cout << "\nScan finished.\n";
    return 0;
}
