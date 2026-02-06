#pragma once
#include <string>
#include <unordered_set>

class ProcessScanner {
public:
    ProcessScanner(const std::string& file);
    void scanRunningProcesses();

private:
    std::unordered_set<std::string> suspicious;
};
