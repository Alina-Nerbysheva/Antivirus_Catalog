#include "BinaryStorage.h"
#include "util/strings.h"

#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>

using namespace std;

const uint32_t FILE_MAGIC = 0x41564952;  // "AVIR" в little-endian
const uint16_t FILE_VERSION = 2;

struct FileHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved;
    uint32_t recordCount;
};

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
            throw runtime_error("Ошибка: Не удалось создать файл " + filePath);
        }
        out.close();
    }
}

void BinaryStorage::overwriteAll(const vector<AntivirusRecord>& records) const {
    ensureParentDir(filePath);
    string tmp = filePath + ".tmp";

    ofstream out(tmp, ios::binary | ios::trunc);
    if (!out.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть временный файл");
    }

    FileHeader hdr{FILE_MAGIC, FILE_VERSION, 0, static_cast<uint32_t>(records.size())};
    out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    if (!out.good()) {
        out.close();
        filesystem::remove(tmp);
        throw runtime_error("Ошибка: Не удалось записать заголовок");
    }

    for (size_t i = 0; i < records.size(); ++i) {
        records[i].validate();
        AntivirusData raw = records[i].raw();
        out.write(reinterpret_cast<const char*>(&raw), sizeof(AntivirusData));
        if (!out.good()) {
            out.close();
            filesystem::remove(tmp);
            throw runtime_error("Ошибка: Не удалось записать в файл");
        }
    }
    out.close();

    error_code ec;
    filesystem::rename(tmp, filePath, ec);
    if (ec) {
        filesystem::remove(tmp, ec);
        throw runtime_error("Ошибка: Не удалось обновить файл каталога");
    }
}

vector<AntivirusRecord> BinaryStorage::readAll() const {
    vector<AntivirusRecord> list;
    if (!filesystem::exists(filePath)) return list;
    uintmax_t fileSize = filesystem::file_size(filePath);
    if (fileSize == 0) return list;
    if (fileSize < sizeof(FileHeader)) {
        throw runtime_error("Ошибка: Файл слишком мал для заголовка");
    }
    ifstream in(filePath, ios::binary);
    if (!in.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть файл для чтения");
    }
    FileHeader hdr{};
    in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!in.good()) {
        in.close();
        throw runtime_error("Ошибка: Не удалось прочитать заголовок");
    }
    if (hdr.magic != FILE_MAGIC) {
        in.close();
        throw runtime_error("Ошибка: Файл не является каталогом антивирусов");
    }
    if (hdr.version != FILE_VERSION) {
        in.close();
        throw runtime_error("Ошибка: Неподдерживаемая версия файла: " + to_string(hdr.version));
    }
    uintmax_t expectedSize = sizeof(FileHeader) + (uintmax_t)hdr.recordCount * sizeof(AntivirusData);
    if (fileSize != expectedSize) {
        in.close();
        throw runtime_error("Ошибка: Размер файла не соответствует заголовку");
    }

    list.reserve(hdr.recordCount);
    for (uint32_t i = 0; i < hdr.recordCount; ++i) {
        AntivirusData raw;
        memset(&raw, 0, sizeof(raw));
        in.read(reinterpret_cast<char*>(&raw), sizeof(raw));
        if (!in.good()) {
            in.close();
            throw runtime_error("Ошибка: Не удалось прочитать записи");
        }
        list.push_back(AntivirusRecord::fromRaw(raw));
    }
    in.close();
    return list;
}

void BinaryStorage::appendRecord(const AntivirusRecord& record) const {
    record.validate();
    vector<AntivirusRecord> list = readAll();
    list.push_back(record);
    overwriteAll(list);
}

bool BinaryStorage::findByName(const string& name, AntivirusRecord& outRecord, size_t& outIndex) const {
    vector<AntivirusRecord> list = readAll();
    string value = lowerCopy(name);
    int i = 0;
    for (const auto& item : list) {
        if (lowerCopy(item.getName()) == value) {
            outRecord = item;
            outIndex = i;
            return true;
        }
        ++i;
    }
    return false;
}

bool BinaryStorage::updateRecordAt(size_t index, const AntivirusRecord& updated) const {
    updated.validate();
    vector<AntivirusRecord> list = readAll();
    if (index >= list.size()) return false;
    list[index] = updated;
    overwriteAll(list);
    return true;
}

bool BinaryStorage::deleteRecordAt(size_t index) const {
    vector<AntivirusRecord> list = readAll();
    if (index >= list.size()) return false;
    list.erase(list.begin() + (ptrdiff_t)index);
    overwriteAll(list);
    return true;
}