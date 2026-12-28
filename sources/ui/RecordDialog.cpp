#include "RecordDialog.h"
#include "Record.h"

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

RecordDialog::RecordDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle("Запись антивируса");
    setModal(true);
    resize(460, 540);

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

    urlEdit = new QLineEdit(this);
    urlEdit->setPlaceholderText("https://...");

    notesEdit = new QLineEdit(this);
    notesEdit->setPlaceholderText("Свободная заметка");

    platformsEdit = new QLineEdit("Windows", this);
    platformsEdit->setPlaceholderText("Windows, Linux, macOS");

    tagsEdit = new QLineEdit(this);
    tagsEdit->setPlaceholderText("бесплатный, для игр, корпоративный");

    form->addRow("URL:", urlEdit);
    form->addRow("Заметки:", notesEdit);
    form->addRow("Платформы:", platformsEdit);
    form->addRow("Теги:", tagsEdit);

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

    urlEdit->setText(item.url);
    notesEdit->setText(item.notes);
    platformsEdit->setText(item.platforms);
    tagsEdit->setText(item.tags);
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
    item.url = urlEdit->text().trimmed();
    item.notes = notesEdit->text().trimmed();
    item.platforms = platformsEdit->text().trimmed();
    item.tags = tagsEdit->text().trimmed();
    return item;
}

void RecordDialog::onSave() {
    if (nameEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите название антивируса");
        nameEdit->setFocus();
        return;
    }
    if (vendorEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите разработчика");
        vendorEdit->setFocus();
        return;
    }
    if (versionEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, "Проверка", "Введите версию");
        versionEdit->setFocus();
        return;
    }
    QString dateText = updateDateEdit->text().trimmed();
    if (!AntivirusRecord::isValidDateString(dateText.toStdString())) {
        QMessageBox::warning(
            this, "Проверка",
            "Введите существующую дату в формате ГГГГ-ММ-ДД "
            "(год " + QString::number(MIN_YEAR) + "-" + QString::number(MAX_YEAR) + ")"
        );
        updateDateEdit->setFocus();
        return;
    }
    QString urlText = urlEdit->text().trimmed();
    if (!urlText.isEmpty() && !urlText.startsWith("http://") && !urlText.startsWith("https://")) {
        QMessageBox::warning(this, "Проверка", "URL должен начинаться с http:// или https://");
        urlEdit->setFocus();
        return;
    }
    QStringList platforms = platformsEdit->text().split(';', Qt::SkipEmptyParts);
    for (const QString& p : platforms) {
        QString trimmed = p.trimmed();
        if (trimmed != "Windows" && trimmed != "Linux" && trimmed != "macOS") {
            QMessageBox::warning(this, "Проверка", "Платформа должна быть Windows, Linux или macOS. Получено: " + trimmed);
            platformsEdit->setFocus();
            return;
        }
    }
    accept();
}