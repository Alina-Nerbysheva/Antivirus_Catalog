#ifndef BINARY_STORAGE_H
#define BINARY_STORAGE_H

#include "Record.h"

#include <cstddef>
#include <string>
#include <vector>

using namespace std;

class BinaryStorage {
public:
    explicit BinaryStorage(string path);

    string getFilePath() const;

    void createEmptyIfNotExists() const;
    void overwriteAll(const vector<AntivirusRecord>& records) const;
    vector<AntivirusRecord> readAll() const;
    void appendRecord(const AntivirusRecord& record) const;

    bool findByName(const string& name, AntivirusRecord& outRecord, size_t& outIndex) const;
    bool updateRecordAt(size_t index, const AntivirusRecord& updated) const;
    bool deleteRecordAt(size_t index) const;

private:
    string filePath;
};

#endif