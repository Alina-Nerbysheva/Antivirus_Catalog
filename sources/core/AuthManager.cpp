#include "AuthManager.h"

#include <QCryptographicHash>

#include <cstring>
#include <limits>
#include <filesystem>
#include <fstream>
#include <random>
#include <stdexcept>

using namespace std;

AuthManager::AuthManager(string filePath) {
    authFilePath = filePath;
}

uint64_t AuthManager::makeSalt() const {
    random_device rd;
    mt19937_64 gen(rd());
    return gen();
}

uint64_t AuthManager::hashPassword(const string& password, uint64_t salt) const {
    QByteArray data;
    data.append(reinterpret_cast<const char*>(&salt), sizeof(salt));
    data.append(password.c_str(), static_cast<int>(password.size()));

    QByteArray catalog = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    for (int i = 0; i < 1000; ++i) {
        catalog = QCryptographicHash::hash(catalog + data, QCryptographicHash::Sha256);
    }

    uint64_t result = 0; // первые 8 байт SHA-256 как uint64_t
    for (int i = 0; i < 8; ++i) {
        result |= (uint64_t)(unsigned char)catalog[i] << (8 * i);
    }
    return result;
}

vector<UserCredentials> AuthManager::readUsers() const {
    vector<UserCredentials> users;
    if (!filesystem::exists(authFilePath)) {
        return users;
    }
    uintmax_t fileSize = filesystem::file_size(authFilePath);
    if (fileSize == 0) return users;
    if (fileSize % sizeof(UserCredentials) != 0) {
        throw runtime_error("Ошибка файла: файл пользователей (users.bin) повреждён");
    }
    const uintmax_t maxEntries = static_cast<uintmax_t>(numeric_limits<size_t>::max() / sizeof(UserCredentials));
    if (fileSize / sizeof(UserCredentials) > maxEntries) {
        throw runtime_error("Ошибка файла: слишком большой размер файла пользователей.");
    }
    ifstream in(authFilePath, ios::binary);
    if (!in.is_open()) {
        throw runtime_error("Ошибка файла: не удалось открыть файл пользователей (users.bin)");
    }

    size_t count = (size_t)(fileSize / sizeof(UserCredentials));
    for (size_t i = 0; i < count; i++) {
        UserCredentials creds;
        memset(&creds, 0, sizeof(creds));
        in.read((char*)&creds, sizeof(creds));
        if (!in.good()) {
            in.close();
            throw runtime_error("Ошибка файла: ошибка чтения данных пользователя.");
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
        throw runtime_error("Ошибка файла: не удалось открыть временный файл пользователей");
    }

    for (size_t i = 0; i < users.size(); i++) {
        out.write((char*)&users[i], sizeof(UserCredentials));
        if (!out.good()) {
            out.close();
            filesystem::remove(tempFile);
            throw runtime_error("Ошибка файла: ошибка записи данных пользователя");
        }
    }
    out.close();

    error_code ec;
    filesystem::rename(tempFile, authFilePath, ec);
    if (ec) {
        filesystem::remove(tempFile, ec);
        throw runtime_error("Ошибка файла: не удалось обновить файл пользователей");
    }
}

bool AuthManager::isInitialized() const {
    if (!filesystem::exists(authFilePath) || !filesystem::is_regular_file(authFilePath)) {
        return false;
    }
    uintmax_t fileSize = filesystem::file_size(authFilePath);
    return fileSize >= sizeof(UserCredentials) && (fileSize % sizeof(UserCredentials) == 0);
}

void AuthManager::registerUser(const string& login, const string& password, int role) {
    if (role != ADMIN && role != READER) {
        role = READER;
    }
    if (login.empty() || login.size() >= MAX_LOGIN_LEN) {
        throw runtime_error("Ошибка доступа: логин должен быть от 1 до 31 символа");
    }
    if (password.size() < 4) {
        throw runtime_error("Ошибка доступа: пароль должен быть не короче 4 символов");
    }
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); i++) {
        if (string(users[i].login) == login) {
            throw runtime_error("Ошибка доступа: пользователь с таким логином уже существует");
        }
    }
    if (users.empty()) { role = ADMIN; }

    UserCredentials creds;
    memset(&creds, 0, sizeof(creds));
    for (size_t i = 0; i < login.size(); i++) {
        creds.login[i] = login[i];
    }
    creds.salt = makeSalt();
    creds.passwordHash = hashPassword(password, creds.salt);
    creds.role = role;
    users.push_back(creds);
    writeUsers(users);
}

int AuthManager::getRole(const string& login) const {
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); i++) {
        if (string(users[i].login) == login) { return (users[i].role == ADMIN) ? ADMIN : READER; }
    }
    return READER;

}

bool AuthManager::verifyLogin(const string& login, const string& password) const {
    if (login.empty()) {
        return false;
    }
    if (!isInitialized()) {
        throw runtime_error("Ошибка доступа: пользователи ещё не зарегистрированы");
    }
    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); i++) {
        if (string(users[i].login) == login) {
            return hashPassword(password, users[i].salt) == users[i].passwordHash;
        }
    }
    return false;
}

void AuthManager::changePassword(const string& login, const string& oldPassword, const string& newPassword) {
    if (newPassword.size() < 4) {
        throw runtime_error("Ошибка доступа: новый пароль должен быть не короче 4 символов.");
    }

    vector<UserCredentials> users = readUsers();
    for (size_t i = 0; i < users.size(); i++) {
        if (string(users[i].login) == login) {
            if (hashPassword(oldPassword, users[i].salt) != users[i].passwordHash) {
                throw runtime_error("Ошибка доступа: старый пароль введён неверно.");
            }
            users[i].salt = makeSalt();
            users[i].passwordHash = hashPassword(newPassword, users[i].salt);
            writeUsers(users);
            return;
        }
    }
    throw runtime_error("Ошибка доступа: пользователь не найден.");
}
