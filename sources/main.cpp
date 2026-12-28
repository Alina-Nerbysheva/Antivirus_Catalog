#include "AuthManager.h"
#include "BinaryStorage.h"
#include "LoginDialog.h"
#include "MainWindow.h"

#include <QApplication>
#include <QDir>
#include <QMessageBox>
#include <QString>
#include <exception>
#include <string>

using namespace std;

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);

    QDir().mkpath("data");
    if (!QFile::exists("data/reference.json")) {
        QFile f("data/reference.json");
        if (f.open(QIODevice::WriteOnly)) {
            f.write("{\n  \"version\": 1,\n  \"records\": []\n}\n");
            f.close();
        }
    }
    string authPath = "data/users.bin";
    string catalogPath = "data/catalog.bin";
    string filteredPath = "data/filtered.bin";

    try {
        AuthManager auth(authPath);
        QString activeUser;
        int activeRole = READER;

        if (!auth.isInitialized()) {
            while (true) {
                LoginDialog setupDlg(LOGIN_MODE_REGISTER, false);
                if (setupDlg.exec() != QDialog::Accepted) {
                    return 0;
                }
                try {
                    auth.registerUser(
                        setupDlg.getLogin().toStdString(),
                        setupDlg.getPassword().toStdString(),
                        ADMIN
                    );
                    activeUser = setupDlg.getLogin();
                    activeRole = ADMIN;
                    QMessageBox::information(
                        nullptr,
                        "Готово",
                        "Создана учётная запись администратора. Теперь доступен полный доступ к каталогу"
                    );
                    break;
                } catch (const exception& error) {
                    QMessageBox::warning(nullptr, "Ошибка настройки", QString::fromStdString(error.what()));
                }
            }
        } else {
            bool firstAttempt = true;
            while (true) {
                LoginDialog loginDlg(LOGIN_MODE_SIGN_IN, false);
                if (!firstAttempt) {
                    loginDlg.setStatusMessage("Неверный логин или пароль.", true);
                }
                firstAttempt = false;

                if (loginDlg.exec() != QDialog::Accepted) {
                    return 0;
                }
                try {
                    if (auth.verifyLogin(loginDlg.getLogin().toStdString(), loginDlg.getPassword().toStdString())) {
                        activeUser = loginDlg.getLogin();
                        activeRole = auth.getRole(activeUser.toStdString());
                        break;
                    }
                } catch (const exception& error) {
                    QMessageBox::warning(nullptr, "Ошибка входа", QString::fromStdString(error.what()));
                }
            }
        }
        BinaryStorage mainStorage(catalogPath);
        BinaryStorage filteredStorage(filteredPath);
        mainStorage.createEmptyIfNotExists();
        filteredStorage.createEmptyIfNotExists();

        MainWindow mainWin(mainStorage, filteredStorage, auth, activeUser, activeRole);
        mainWin.show();
        return app.exec();
    } catch (const exception& error) {
        QMessageBox::critical(nullptr, "Ошибка", QString::fromStdString(error.what()));
        return 1;
    }
}