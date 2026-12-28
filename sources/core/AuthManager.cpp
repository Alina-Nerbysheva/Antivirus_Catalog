#include "AuthManager.h"

#include <QByteArray>
#include <QCryptographicHash>
#include <QPasswordDigestor>
#include <QRandomGenerator>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>

using namespace std;

// для защиты от чужого файла
static const uint32_t USERS_MAGIC = 0x55535233;
static const uint32_t USERS_FORMAT_VERSION = 3;

struct UsersFileHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
};

static bool constantTime(const uint8_t* a, const uint8_t* b, size_t len) { // сравниваем
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

AuthManager::AuthManager(string filePath) {
    authFilePath = filePath;
}

void AuthManager::makeSalt(uint8_t out[SALT_LEN]) const {
    QRandomGenerator* rng = QRandomGenerator::system();
    for (int i = 0; i < SALT_LEN; ++i) {
        out[i] = static_cast<uint8_t>(rng->bounded(256));
    }
}

void AuthManager::hashPassword(const string& password, const uint8_t salt[SALT_LEN], uint8_t out[HASH_LEN]) const {
    QByteArray passBytes = QByteArray::fromStdString(password);
    QByteArray saltBytes(reinterpret_cast<const char*>(salt), SALT_LEN);

    QByteArray hash = QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha256, passBytes, saltBytes, PBKDF2_ITERATIONS, HASH_LEN);
    if (hash.size() != HASH_LEN) {
        throw runtime_error("Ошибка: Не удалось вычислить хеш пароля");
    }
    memcpy(out, hash.constData(), HASH_LEN);
}

vector<UserCredentials> AuthManager::readUsers() const {
    vector<UserCredentials> users;
    if (!filesystem::exists(authFilePath)) {
        return users;
    }
    uintmax_t fileSize = filesystem::file_size(authFilePath);
    if (fileSize == 0) return users;

    if (fileSize < sizeof(UsersFileHeader)) {
        throw runtime_error("Ошибка: Файл users.bin поврежден");
    }
    
    ifstream in(authFilePath, ios::binary);
    
    if (!in.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть файл users.bin");
    }

    UsersFileHeader hdr{};
    in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!in.good()) {
        in.close();
        throw runtime_error("Ошибка: Не удалось прочитать заголовок users.bin");
    }
    if (hdr.magic != USERS_MAGIC) {
        in.close();
        throw runtime_error("Ошибка: users.bin не ожидаемый формат (удалите файл и пересоздайте учетную запись)");
    }
    if (hdr.version != USERS_FORMAT_VERSION) {
        in.close();
        throw runtime_error("Ошибка: Неподдерживаемая версия users.bin: " + to_string(hdr.version));
    }
    uintmax_t expect = sizeof(UsersFileHeader) + static_cast<uintmax_t>(hdr.count) * sizeof(UserCredentials);
    if (fileSize != expect) {
        in.close();
        throw runtime_error("Ошибка: Размер users.bin не соответствует заголовку");
    }

    users.reserve(hdr.count);
    for (size_t i = 0; i < hdr.count; ++i) {
        UserCredentials creds;
        memset(&creds, 0, sizeof(creds));
        in.read(reinterpret_cast<char*>(&creds), sizeof(creds));
        if (!in.good()) {
            in.close();
            throw runtime_error("Ошибка: Не удалось прочитать данные пользователя");
        }
        creds.login[MAX_LOGIN_LEN - 1] = '\0';
        users.push_back(creds);
    }
    in.close();
    return users;
}

void AuthManager::writeUsers(const vector<UserCredentials>& users) const {
    filesystem::path p(authFilePath);
    if (p.has_parent_path()) {
        filesystem::create_directories(p.parent_path());
    }

    string tempFile = authFilePath + ".tmp";
    ofstream out(tempFile, ios::binary | ios::trunc);
    if (!out.is_open()) {
        throw runtime_error("Ошибка: Не удалось открыть временный файл пользователей");
    }
    UsersFileHeader hdr{};
    hdr.magic = USERS_MAGIC;
    hdr.version = USERS_FORMAT_VERSION;
    hdr.count = static_cast<uint32_t>(users.size());
    hdr.reserved = 0;

    out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    if (!out.good()) {
        out.close();
        filesystem::remove(tempFile);
        throw runtime_error("Ошибка: Не удалось записать заголовок users.bin");
    }

    for (size_t i = 0; i < users.size(); ++i) {
        out.write(reinterpret_cast<const char*>(&users[i]), sizeof(UserCredentials));
        if (!out.good()) {
            out.close();
            filesystem::remove(tempFile);
            throw runtime_error("Ошибка: Не удалось записать данные пользователя");
        }
    }
    out.close();

    error_code ec;
    filesystem::rename(tempFile, authFilePath, ec);
    if (ec) {
        filesystem::remove(tempFile, ec);
        throw runtime_error("Ошибка: Не удалось обновить файл пользователей");
    }
}

bool AuthManager::isInitialized() const {
    if (!filesystem::exists(authFilePath) || !filesystem::is_regular_file(authFilePath)) {
        return false;
    }
    uintmax_t fileSize = filesystem::file_size(authFilePath);
    if (fileSize < sizeof(UsersFileHeader)) return false;

    ifstream in(authFilePath, ios::binary);
    if (!in.is_open()) return false;
    
    UsersFileHeader hdr{};
    in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    in.close();
    if (!in.good()) return false;

    if (hdr.magic != USERS_MAGIC || hdr.version != USERS_FORMAT_VERSION) return false;

    uintmax_t expect = sizeof(UsersFileHeader) + static_cast<uintmax_t>(hdr.count) * sizeof(UserCredentials);
    return fileSize == expect && hdr.count >= 1;

}

void AuthManager::registerUser(const string& login, const string& password, int role) {
    if (role != ADMIN && role != READER) role = READER;
    if (login.empty() || login.size() >= MAX_LOGIN_LEN) {
        throw runtime_error("Ошибка: Логин должен быть от 1 до 31 символа");
    }
    if (password.size() < 6) {
        throw runtime_error("Ошибка: Пароль должен быть не короче 6 символов");
    }
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); ++i) {
        if (string(users[i].login) == login) {
            throw runtime_error("Ошибка: Пользователь с таким логином уже существует");
        }
    }
    if (users.empty()) role = ADMIN;

    UserCredentials creds;
    memset(&creds, 0, sizeof(creds));
    for (size_t i = 0; i < login.size(); ++i) {
        creds.login[i] = login[i];
    }
    
    makeSalt(creds.salt);
    hashPassword(password, creds.salt, creds.passwordHash);
    creds.role = role;

    users.push_back(creds);
    writeUsers(users);
}

int AuthManager::getRole(const string& login) const {
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); ++i) {
        if (string(users[i].login) == login) return (users[i].role == ADMIN) ? ADMIN : READER;
    }
    return READER;
}

bool AuthManager::verifyLogin(const string& login, const string& password) const {
    if (login.empty()) return false;
    if (!isInitialized()) {
        throw runtime_error("Ошибка: Пользователи еще не зарегистрированы");
    }
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); ++i) {
        if (string(users[i].login) == login) {
            uint8_t computed[HASH_LEN];
            hashPassword(password, users[i].salt, computed);
            return constantTime(computed, users[i].passwordHash, HASH_LEN);
        }
    }
    // user не найден, все равно считаем
    uint8_t noSalt[SALT_LEN] = {0};
    uint8_t noHash[HASH_LEN];
    hashPassword(password, noSalt, noHash);
    return false;
}

void AuthManager::changePassword(const string& login, const string& oldPassword, const string& newPassword) {
    if (newPassword.size() < 6) {
        throw runtime_error("Ошибка: Новый пароль должен быть не короче 6 символов");
    }

    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); ++i) {
        if (string(users[i].login) == login) {
            uint8_t computed[HASH_LEN];
            hashPassword(oldPassword, users[i].salt, computed);
            if (!constantTime(computed, users[i].passwordHash, HASH_LEN)) {
                throw runtime_error("Ошибка: Старый пароль введен неверно");
            }
            makeSalt(users[i].salt);
            hashPassword(newPassword, users[i].salt, users[i].passwordHash);
            writeUsers(users);
            return;
        }
    }
    throw runtime_error("Ошибка: Пользователь не найден");
}
