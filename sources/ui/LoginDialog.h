#ifndef LOGINDIALOG_H
#define LOGINDIALOG_H

#include <QDialog>
#include <QString>

class QLabel;
class QComboBox;
class QLineEdit;
class QPushButton;

enum LoginMode {
    LOGIN_MODE_SIGN_IN = 0,
    LOGIN_MODE_REGISTER = 1
};

class LoginDialog : public QDialog {
    Q_OBJECT

public:
    explicit LoginDialog(int mode, bool showRole = false, QWidget* parent = nullptr);

    QString getLogin() const;
    QString getPassword() const;
    QString getConfirmPassword() const;
    int getUserRole() const;

    void setStatusMessage(const QString& text, bool isError = false);

private slots:
    void onSubmit();

private:
    int dialogMode;
    bool hasRole;
    QLabel* hintLabel;
    QLineEdit* loginEdit;
    QLineEdit* passwordEdit;
    QLineEdit* confirmEdit;
    QComboBox* roleCombo;
    QLabel* statusLabel;
    QPushButton* submitBtn;
};

#endif