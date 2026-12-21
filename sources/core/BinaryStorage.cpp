#include "BinaryStorage.h"

#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>

using namespace std;

static string lowerCopy(string str) {
    for (size_t i = 0; i < str.size(); i++) {
        str[i] = (char)tolower((unsigned char)str[i]);
    }
    return str;
}

static void ensureParentDir(const string& path) {
    filesystem::path p(path);
    if (p.has_parent_path()) {
        filesystem::create_directories(p.parent_path());
    }
}

BinaryStorage::BinaryStorage(string path) {
    filePath = path;
}

string BinaryStorage::getFilePath() const {
    return filePath;
}

void BinaryStorage::createEmptyIfNotExists() const {
    ensureParentDir(filePath);
    if (!filesystem::exists(filePath)) {
        ofstream out(filePath, ios::binary);
        if (!out.is_open()) {
            throw runtime_error("Ошибка файла: не удалось создать файл " + filePath);
        }
        out.close();
    }
}

void BinaryStorage::overwriteAll(const vector<AntivirusRecord>& records) const {
    ensureParentDir(filePath);
    string tmp = filePath + ".tmp";

    ofstream out(tmp, ios::binary | ios::trunc);
    if (!out.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть временный файл.");
    }

    for (size_t i = 0; i < records.size(); i++) {
        records[i].validate();
        AntivirusData raw = records[i].raw();
        out.write((char*)&raw, sizeof(AntivirusData));
        if (!out.good()) {
            out.close();
            filesystem::remove(tmp);
            throw runtime_error("Ошибка файла: ошибка при записи в файл.");
        }
    }
    out.close();

    error_code ec;
    filesystem::rename(tmp, filePath, ec);
    if (ec) {
        filesystem::remove(tmp, ec);
        throw runtime_error("Ошибка файла: не удалось обновить файл каталога");
    }
}

vector<AntivirusRecord> BinaryStorage::readAll() const {
    vector<AntivirusRecord> list;
    if (!filesystem::exists(filePath)) {
        return list;
    }

    uintmax_t fileSize = filesystem::file_size(filePath);
    if (fileSize == 0) {
        return list;
    }
    if (fileSize % sizeof(AntivirusData) != 0) {
        throw runtime_error("Ошибка файла: файл повреждён (неверный размер данных).");
    }

    ifstream in(filePath, ios::binary);
    if (!in.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл для чтения.");
    }

    size_t count = (size_t)(fileSize / sizeof(AntivirusData));
    for (size_t i = 0; i < count; i++) {
        AntivirusData raw;
        memset(&raw, 0, sizeof(raw));
        in.read((char*)&raw, sizeof(raw));
        if (!in.good()) {
            in.close();
            throw runtime_error("Ошибка файла: ошибка при чтении записи.");
        }
        list.push_back(AntivirusRecord::fromRaw(raw));
    }
    in.close();
    return list;
}

void BinaryStorage::appendRecord(const AntivirusRecord& record) const {
    record.validate();
    ensureParentDir(filePath);

    ofstream out(filePath, ios::binary | ios::app);
    if (!out.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл для добавления.");
    }

    AntivirusData raw = record.raw();
    out.write((char*)&raw, sizeof(raw));
    if (!out.good()) {
        out.close();
        throw runtime_error("Ошибка файла: ошибка при добавлении записи.");
    }
    out.close();
}

bool BinaryStorage::findByName(const string& name, AntivirusRecord& outRecord, size_t& outIndex) const {
    vector<AntivirusRecord> list = readAll();
    string value = lowerCopy(name);

    for (size_t i = 0; i < list.size(); i++) {
        if (lowerCopy(list[i].getName()) == value) {
            outRecord = list[i];
            outIndex = i;
            return true;
        }
    }
    return false;
}

bool BinaryStorage::updateRecordAt(size_t index, const AntivirusRecord& updated) const {
    updated.validate();
    vector<AntivirusRecord> list = readAll();
    if (index >= list.size()) {
        return false;
    }
    list[index] = updated;
    overwriteAll(list);
    return true;
}

bool BinaryStorage::deleteRecordAt(size_t index) const {
    vector<AntivirusRecord> list = readAll();
    if (index >= list.size()) {
        return false;
    }
    vector<AntivirusRecord> updatedList;
    for (size_t i = 0; i < list.size(); i++) {
        if (i != index) {
            updatedList.push_back(list[i]);
        }
    }
    overwriteAll(updatedList);
    return true;
}