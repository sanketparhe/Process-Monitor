#include "ProcessScanner.h"
#include <windows.h>
#include <tlhelp32.h>
#include <fstream>
#include <iostream>

ProcessScanner::ProcessScanner(const std::string& file) {
    std::ifstream in(file);
    std::string name;
    while (getline(in, name)) {
        if (!name.empty())
            suspicious.insert(name);
    }
}

void ProcessScanner::scanRunningProcesses() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (snapshot == INVALID_HANDLE_VALUE)
        return;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            std::string processName = pe.szExeFile;

            if (suspicious.count(processName)) {
                std::cout << "[SUSPICIOUS] " << processName
                          << "  PID: " << pe.th32ProcessID << std::endl;
            }

        } while (Process32Next(snapshot, &pe));
    }

    CloseHandle(snapshot);
}
