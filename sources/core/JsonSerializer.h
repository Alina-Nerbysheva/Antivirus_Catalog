#ifndef JSON_SERIALIZER_H
#define JSON_SERIALIZER_H

#include "Record.h"

#include <string>
#include <vector>

using namespace std;

class JsonSerializer {
public:
    static vector<AntivirusRecord> importFromFile(const string& path, vector<string>* errors = nullptr);
    static void exportToFile(const string& path, const vector<AntivirusRecord>& records);
};

#endif