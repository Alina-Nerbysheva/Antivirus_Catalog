#include "LoginDialog.h"
#include "AuthManager.h"

#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QComboBox>

LoginDialog::LoginDialog(int mode, bool showRole, QWidget* parent) : QDialog(parent), dialogMode(mode), hasRole(showRole), confirmEdit(nullptr), roleCombo(nullptr) {
    bool isRegister = (dialogMode == LOGIN_MODE_REGISTER);

    setWindowTitle(isRegister ? "Первичная настройка доступа" : "Вход в справочник");
    setModal(true);
    resize(390, isRegister ? (hasRole ? 270 : 230) : 195);

    auto* layout = new QVBoxLayout(this);

    QString hintText = isRegister ? "Создайте учётную запись для доступа к общему каталогу:" : "Введите логин и пароль для входа в общий каталог:";
    hintLabel = new QLabel(hintText, this);
    hintLabel->setWordWrap(true);
    layout->addWidget(hintLabel);

    auto* form = new QFormLayout();

    loginEdit = new QLineEdit(this);
    loginEdit->setMaxLength(31);
    loginEdit->setPlaceholderText(isRegister ? "Например: admin" : "Введите логин");

    passwordEdit = new QLineEdit(this);
    passwordEdit->setEchoMode(QLineEdit::Password);
    passwordEdit->setPlaceholderText("Введите пароль");

    form->addRow("Логин:", loginEdit);
    form->addRow("Пароль:", passwordEdit);

    if (isRegister) {
        confirmEdit = new QLineEdit(this);
        confirmEdit->setEchoMode(QLineEdit::Password);
        confirmEdit->setPlaceholderText("Повторите пароль");
        form->addRow("Ещё раз:", confirmEdit);
        if (hasRole) {
            roleCombo = new QComboBox(this);
            roleCombo->addItem("Читатель (только просмотр)", READER);
            roleCombo->addItem("Администратор (полный доступ)", ADMIN);
            form->addRow("Роль: ", roleCombo);
        }
    }
    layout->addLayout(form);

    statusLabel = new QLabel("", this);
    statusLabel->setWordWrap(true);
    layout->addWidget(statusLabel);

    auto* buttons = new QHBoxLayout();
    buttons->addStretch();

    auto* cancelBtn = new QPushButton("Отмена", this);
    submitBtn = new QPushButton(isRegister ? "Создать" : "Войти", this);
    submitBtn->setDefault(false);

    buttons->addWidget(cancelBtn);
    buttons->addWidget(submitBtn);
    layout->addLayout(buttons);

    connect(loginEdit, &QLineEdit::returnPressed, this, [this]() { passwordEdit->setFocus(); });

    if (isRegister && confirmEdit) {
        connect(passwordEdit, &QLineEdit::returnPressed, this, [this]() { confirmEdit->setFocus(); });
        connect(confirmEdit, &QLineEdit::returnPressed, this, &LoginDialog::onSubmit);
    } else {
        connect(passwordEdit, &QLineEdit::returnPressed, this, &LoginDialog::onSubmit);
    }
    connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
    connect(submitBtn, &QPushButton::clicked, this, &LoginDialog::onSubmit);
}

QString LoginDialog::getLogin() const {
    return loginEdit->text().trimmed();
}

QString LoginDialog::getPassword() const {
    return passwordEdit->text();
}

QString LoginDialog::getConfirmPassword() const {
    return confirmEdit ? confirmEdit->text() : QString();
}

int LoginDialog::getUserRole() const {
    return roleCombo ? roleCombo->currentData().toInt() : READER;
}

void LoginDialog::setStatusMessage(const QString& text, bool isError) {
    if (isError) {
        statusLabel->setStyleSheet("color: #e57373;");
    } else {
        statusLabel->setStyleSheet("color: #81c784;");
    }
    statusLabel->setText(text);
}

void LoginDialog::onSubmit() {
    if (getLogin().isEmpty()) {
        setStatusMessage("Введите логин.", true);
        loginEdit->setFocus();
        return;
    }
    if (getPassword().isEmpty()) {
        setStatusMessage("Введите пароль.", true);
        passwordEdit->setFocus();
        return;
    }
    if (dialogMode == LOGIN_MODE_REGISTER) {
        if (getPassword().size() < 4) {
            setStatusMessage("Пароль должен быть не короче 4 символов.", true);
            passwordEdit->setFocus();
            return;
        }
        if (getPassword() != getConfirmPassword()) {
            setStatusMessage("Пароли не совпадают.", true);
            confirmEdit->setFocus();
            return;
        }
    }
    accept();
}