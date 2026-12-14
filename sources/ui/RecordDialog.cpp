#include "RecordDialog.h"

#include <QComboBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

static QDoubleSpinBox* makeScoreBox(QWidget* parent) {
    QDoubleSpinBox* box = new QDoubleSpinBox(parent);
    box->setRange(0.0, 10.0);
    box->setDecimals(1);
    box->setSingleStep(0.5);
    box->setValue(8.0);
    return box;
}

static bool isValidDateText(const QString& date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') {
        return false;
    }
    for (int i = 0; i < date.size(); i++) {
        if (i == 4 || i == 7) {
            continue;
        }
        if (!date[i].isDigit()) {
            return false;
        }
    }
    int month = date.mid(5, 2).toInt();
    int day = date.mid(8, 2).toInt();
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

RecordDialog::RecordDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle("Запись антивируса");
    setModal(true);
    resize(400, 360);

    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    QFormLayout* form = new QFormLayout();

    nameEdit = new QLineEdit(this);
    vendorEdit = new QLineEdit(this);
    versionEdit = new QLineEdit("1.0", this);
    updateDateEdit = new QLineEdit("2026-12-01", this);

    licenseCombo = new QComboBox(this);
    licenseCombo->addItem("Коммерческая", 1);
    licenseCombo->addItem("Бесплатная", 2);
    licenseCombo->addItem("Условно-бесплатная", 3);

    yearSpin = new QSpinBox(this);
    yearSpin->setRange(1985, 2026);
    yearSpin->setValue(2026);

    protectionSpin = makeScoreBox(this);
    performanceSpin = makeScoreBox(this);
    featuresSpin = makeScoreBox(this);
    falsePosSpin = makeScoreBox(this);

    form->addRow("Название:", nameEdit);
    form->addRow("Разработчик:", vendorEdit);
    form->addRow("Версия:", versionEdit);
    form->addRow("Обновление:", updateDateEdit);
    form->addRow("Лицензия:", licenseCombo);
    form->addRow("Год:", yearSpin);
    form->addRow("Защита (0-10):", protectionSpin);
    form->addRow("Скорость (0-10):", performanceSpin);
    form->addRow("Функции (0-10):", featuresSpin);
    form->addRow("Ложные тревоги (0-10):", falsePosSpin);
    mainLayout->addLayout(form);

    QHBoxLayout* buttons = new QHBoxLayout();
    buttons->addStretch();
    QPushButton* cancelBtn = new QPushButton("Отмена", this);
    QPushButton* okBtn = new QPushButton("Готово", this);
    buttons->addWidget(cancelBtn);
    buttons->addWidget(okBtn);
    mainLayout->addLayout(buttons);

    connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
    connect(okBtn, &QPushButton::clicked, this, &RecordDialog::onSave);
}

void RecordDialog::setItem(const AntivirusUiItem& item) {
    nameEdit->setText(item.name);
    vendorEdit->setText(item.vendor);
    versionEdit->setText(item.version);
    updateDateEdit->setText(item.updateDate);

    int idx = licenseCombo->findData(item.licenseCode);
    if (idx >= 0) {
        licenseCombo->setCurrentIndex(idx);
    } else {
        licenseCombo->setCurrentIndex(0);
    }
    yearSpin->setValue(item.releaseYear);
    protectionSpin->setValue(item.scoreProtection);
    performanceSpin->setValue(item.scorePerformance);
    featuresSpin->setValue(item.scoreFeatures);
    falsePosSpin->setValue(item.scoreFalsePos);
}

AntivirusUiItem RecordDialog::getItem() const {
    AntivirusUiItem item;
    item.name = nameEdit->text().trimmed();
    item.vendor = vendorEdit->text().trimmed();
    item.version = versionEdit->text().trimmed();
    item.updateDate = updateDateEdit->text().trimmed();
    item.licenseCode = licenseCombo->currentData().toInt();
    item.releaseYear = yearSpin->value();
    item.scoreProtection = protectionSpin->value();
    item.scorePerformance = performanceSpin->value();
    item.scoreFeatures = featuresSpin->value();
    item.scoreFalsePos = falsePosSpin->value();
    return item;
}

void RecordDialog::onSave() {
    if (nameEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите название антивируса.");
        nameEdit->setFocus();
        return;
    }
    if (vendorEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите разработчика.");
        vendorEdit->setFocus();
        return;
    }
    if (versionEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите версию.");
        versionEdit->setFocus();
        return;
    }
    QString dateText = updateDateEdit->text().trimmed();
    if (!isValidDateText(dateText)) {
        QMessageBox::warning(this, "Проверка", "Введите дату обновления в формате ГГГГ-ММ-ДД.");
        updateDateEdit->setFocus();
        return;
    }
    accept();
}