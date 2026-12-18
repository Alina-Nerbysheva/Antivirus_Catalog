#include "MainWindow.h"
#include "LoginDialog.h"

#include <QAction>
#include <QBrush>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDoubleSpinBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <exception>

using namespace std;

static AntivirusUiItem recordToUi(const AntivirusRecord& rec) {
    AntivirusUiItem item;
    item.name = QString::fromStdString(rec.getName());
    item.vendor = QString::fromStdString(rec.getVendor());
    item.version = QString::fromStdString(rec.getVersion());
    item.updateDate = QString::fromStdString(rec.getUpdateDate());
    item.licenseCode = rec.getLicenseType();
    item.releaseYear = rec.getReleaseYear();
    item.scoreProtection = rec.getScoreProtection();
    item.scorePerformance = rec.getScorePerformance();
    item.scoreFeatures = rec.getScoreFeatures();
    item.scoreFalsePos = rec.getScoreFalsePos();
    return item;
}

static AntivirusRecord uiToRecord(const AntivirusUiItem& item) {
    return AntivirusRecord(
        item.name.toStdString(),
        item.vendor.toStdString(),
        item.version.toStdString(),
        item.updateDate.toStdString(),
        item.licenseCode,
        item.releaseYear,
        item.scoreProtection,
        item.scorePerformance,
        item.scoreFeatures,
        item.scoreFalsePos,
        true
    );
}

static QString makeRecordDescription(const AntivirusRecord& rec, int maxAgeDays) {
    QString desc = "«" + QString::fromStdString(rec.getName()) + "» (" + QString::fromStdString(rec.getVendor()) + ", v" +
        QString::fromStdString(rec.getVersion()) + ", " + QString::number(rec.getReleaseYear()) + " г.)\n";
    desc += "Лицензия: " + QString::fromStdString(AntivirusRecord::licenseTypeToString(rec.getLicenseType())) + "\n";
    desc += "Обновление баз: " + QString::fromStdString(rec.getUpdateDate());
    if (isOutdated(rec, maxAgeDays)) {
        desc += " (устарели, прошло " + QString::number(daysSinceDate(rec.getUpdateDate())) + " дн.)\n\n";
    } else {
        desc += " (актуальны)\n\n";
    }
    desc += "Защита: " + QString::number(rec.getScoreProtection(), 'f', 1) + " | Скорость: " + QString::number(rec.getScorePerformance(), 'f', 1) + "\n";
    desc += "Функции: " + QString::number(rec.getScoreFeatures(), 'f', 1) + " | Ложные тревоги: " + QString::number(rec.getScoreFalsePos(), 'f', 1) + "\n";
    desc += "Итоговый рейтинг: " + QString::number(rec.calculateTotalRating(), 'f', 1) + " / 10.0";
    return desc;
}

static bool askFilterParams(FilterParams& outParams, QWidget* parent) {
    QDialog dlg(parent);
    dlg.setWindowTitle("Фильтрация записей");
    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    QFormLayout* form = new QFormLayout();

    QComboBox* licCombo = new QComboBox(&dlg);
    licCombo->addItem("Все лицензии", 0);
    licCombo->addItem("Коммерческая", 1);
    licCombo->addItem("Бесплатная", 2);
    licCombo->addItem("Условно-бесплатная", 3);

    QSpinBox* yearSpin = new QSpinBox(&dlg);
    yearSpin->setRange(1985, 2026);

    QDoubleSpinBox* ratingSpin = new QDoubleSpinBox(&dlg);
    ratingSpin->setRange(0.0, 10.0);
    ratingSpin->setSingleStep(0.5);
    ratingSpin->setDecimals(1);

    form->addRow("Лицензия:", licCombo);
    form->addRow("Год от:", yearSpin);
    form->addRow("Рейтинг от:", ratingSpin);
    layout->addLayout(form);

    QHBoxLayout* btns = new QHBoxLayout();
    QPushButton* okBtn = new QPushButton("Применить", &dlg);
    QPushButton* cancelBtn = new QPushButton("Отмена", &dlg);
    btns->addStretch();
    btns->addWidget(okBtn);
    btns->addWidget(cancelBtn);
    layout->addLayout(btns);

    QObject::connect(okBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    QObject::connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) return false;
    outParams.licenseType = licCombo->currentData().toInt();
    outParams.minYear = yearSpin->value();
    outParams.minRating = ratingSpin->value();
    return true;
}

static bool askPasswordChange(const QString& userLogin, QString& outOldPass, QString& outNewPass, QWidget* parent) {
    QDialog dlg(parent);
    dlg.setWindowTitle("Смена пароля");
    dlg.setModal(true);

    QVBoxLayout* layout = new QVBoxLayout(&dlg);
    layout->addWidget(new QLabel("Пользователь: " + userLogin, &dlg));

    QFormLayout* form = new QFormLayout();
    QLineEdit* oldEdit = new QLineEdit(&dlg);
    oldEdit->setEchoMode(QLineEdit::Password);
    QLineEdit* newEdit = new QLineEdit(&dlg);
    newEdit->setEchoMode(QLineEdit::Password);
    QLineEdit* repEdit = new QLineEdit(&dlg);
    repEdit->setEchoMode(QLineEdit::Password);

    form->addRow("Старый пароль:", oldEdit);
    form->addRow("Новый пароль:", newEdit);
    form->addRow("Ещё раз:", repEdit);
    layout->addLayout(form);

    QHBoxLayout* btns = new QHBoxLayout();
    QPushButton* okBtn = new QPushButton("Сохранить", &dlg);
    QPushButton* cancelBtn = new QPushButton("Отмена", &dlg);
    okBtn->setDefault(true);
    btns->addStretch();
    btns->addWidget(cancelBtn);
    btns->addWidget(okBtn);
    layout->addLayout(btns);

    QObject::connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    QObject::connect(okBtn, &QPushButton::clicked, &dlg, [&]() {
        if (oldEdit->text().isEmpty() || newEdit->text().isEmpty()) {
            QMessageBox::warning(&dlg, "Проверка", "Заполните старый и новый пароль.");
            return;
        }
        if (newEdit->text().size() < 4) {
            QMessageBox::warning(&dlg, "Проверка", "Новый пароль должен быть не короче 4 символов.");
            return;
        }
        if (newEdit->text() != repEdit->text()) {
            QMessageBox::warning(&dlg, "Проверка", "Новые пароли не совпадают.");
            return;
        }
        dlg.accept();
    });

    if (dlg.exec() != QDialog::Accepted) return false;
    outOldPass = oldEdit->text();
    outNewPass = newEdit->text();
    return true;
}

static QString makeStatsText(const StatsInfo& stats) {
    QString msg = "Всего записей: " + QString::number((int)stats.totalCount) + "\n\n";
    msg += "Коммерческая: " + QString::number((int)stats.commercialCount) + " (ср. " + QString::number(stats.avgCommercialRating, 'f', 1) + ")\n";
    msg += "Бесплатная: " + QString::number((int)stats.freeCount) + " (ср. " + QString::number(stats.avgFreeRating, 'f', 1) + ")\n";
    msg += "Условно-бесплатная: " + QString::number((int)stats.freemiumCount) + " (ср. " + QString::number(stats.avgFreemiumRating, 'f', 1) + ")\n\n";
    msg += "Устаревших записей: " + QString::number((int)stats.outdatedCount) + "\n";
    if (!stats.latestUpdateDate.empty()) {
        msg += "Последнее обновление: " + QString::fromStdString(stats.latestUpdateDate) + "\n";
    }
    msg += stats.hasTopRecord ? ("Лучший рейтинг: " + QString::fromStdString(stats.topRecord.getName()) + " (" + 
        QString::number(stats.topRecord.calculateTotalRating(), 'f', 1) + ")") : "Лучший рейтинг: нет записей";
    return msg;
}

MainWindow::MainWindow(BinaryStorage& mainFile, BinaryStorage& filteredFile, AuthManager& authManager, const QString& userName, QWidget* parent)
        : QMainWindow(parent), mainStorage(mainFile), filteredStorage(filteredFile), auth(authManager), currentUser(userName), maxAgeDays(365) {
    setWindowTitle("Справочник антивирусных программ");
    setupUi();
    reloadTable();
}

void MainWindow::setupUi() {
    resize(1040, 580);

    QMenu* fileMenu = menuBar()->addMenu("Файл");
    connect(fileMenu->addAction("Зарегистрировать пользователя"), &QAction::triggered, this, &MainWindow::onRegisterUser);
    connect(fileMenu->addAction("Сменить пароль"), &QAction::triggered, this, &MainWindow::onChangePassword);
    fileMenu->addSeparator();
    connect(fileMenu->addAction("Экспорт в CSV"), &QAction::triggered, this, &MainWindow::onExportCsv);
    connect(fileMenu->addAction("Импорт из CSV"), &QAction::triggered, this, &MainWindow::onImportCsv);
    connect(fileMenu->addAction("Обновить из файла"), &QAction::triggered, this, &MainWindow::reloadTable);
    fileMenu->addSeparator();
    connect(fileMenu->addAction("Выход"), &QAction::triggered, this, &QWidget::close);

    QMenu* recMenu = menuBar()->addMenu("Записи");
    connect(recMenu->addAction("Добавить"), &QAction::triggered, this, &MainWindow::onAdd);
    connect(recMenu->addAction("Изменить"), &QAction::triggered, this, &MainWindow::onEdit);
    connect(recMenu->addAction("Удалить"), &QAction::triggered, this, &MainWindow::onDelete);
    connect(recMenu->addAction("Поиск"), &QAction::triggered, this, &MainWindow::onSearch);
    connect(recMenu->addAction("Фильтр"), &QAction::triggered, this, &MainWindow::onFilter);

    QMenu* opsMenu = menuBar()->addMenu("Операции");
    connect(opsMenu->addAction("Проверить актуальность баз"), &QAction::triggered, this, &MainWindow::onCheckActualDates);
    connect(opsMenu->addAction("Сформировать 2-й файл"), &QAction::triggered, this, &MainWindow::onExportSecondFile);
    connect(opsMenu->addAction("Показать 2-й файл"), &QAction::triggered, this, &MainWindow::onViewSecondFile);
    connect(opsMenu->addAction("Статистика"), &QAction::triggered, this, &MainWindow::onShowStats);

    QMenu* helpMenu = menuBar()->addMenu("Справка");
    connect(helpMenu->addAction("О программе"), &QAction::triggered, this, [this]() {
        QMessageBox::information(this, "О программе", 
            "Справочник антивирусных программ\n\n"
            "Каталог: " + QString::fromStdString(mainStorage.getFilePath()) + "\n"
            "Пользователи: data/users.bin\n"
            "Второй файл: data/filtered.bin\n\n"
            "Пользователь: " + currentUser
        );
    });

    connect(helpMenu->addAction("Справка"), &QAction::triggered, this, [this]() {
        QMessageBox::information(
            this,
            "Справка",
            "• Клик по названию – описание записи.\n"
            "• Устаревшие базы (> 365 дней) подсвечены красным.\n"
            "• Рейтинг считается автоматически: защита 40%, скорость 20%, функции 20%, ложные тревоги 10%, цена 10%.\n"
            "• 2-й файл: коммерческая лицензия, рейтинг ≥ 8.0.\n"
            "• CSV: разделитель «;», колонки Название;Разработчик;Версия;Дата обновления;Лицензия;Год выпуска;Защита;Скорость;Функции;Ложные тревоги;Активна."
        );
    });

    QWidget* central = new QWidget(this);
    setCentralWidget(central);
    QVBoxLayout* mainLayout = new QVBoxLayout(central);

    QHBoxLayout* sortBar = new QHBoxLayout();
    sortFieldCombo = new QComboBox(this);
    sortFieldCombo->addItem("Название (А-Я)", SORT_BY_NAME);
    sortFieldCombo->addItem("Разработчик", SORT_BY_VENDOR);
    sortFieldCombo->addItem("Лицензия", SORT_BY_LICENSE);
    sortFieldCombo->addItem("Год", SORT_BY_YEAR);
    sortFieldCombo->addItem("Дата обновления", SORT_BY_UPDATE_DATE);
    sortFieldCombo->addItem("Рейтинг", SORT_BY_RATING);

    sortOrderCombo = new QComboBox(this);
    sortOrderCombo->addItem("По возрастанию", true);
    sortOrderCombo->addItem("По убыванию", false);

    QPushButton* sortBtn = new QPushButton("Сортировать", this);
    QPushButton* resetBtn = new QPushButton("Сбросить", this);
    connect(sortBtn, &QPushButton::clicked, this, &MainWindow::onApplySort);
    connect(resetBtn, &QPushButton::clicked, this, &MainWindow::onResetSort);

    QLabel* tipLabel = new QLabel("Нажмите на название для описания", this);
    tipLabel->setStyleSheet("color: #9aa5b4;");

    sortBar->addWidget(new QLabel("Сортировка:", this));
    sortBar->addWidget(sortFieldCombo);
    sortBar->addWidget(sortOrderCombo);
    sortBar->addWidget(sortBtn);
    sortBar->addWidget(resetBtn);
    sortBar->addStretch();
    sortBar->addWidget(tipLabel);
    mainLayout->addLayout(sortBar);

    table = new QTableWidget(this);
    table->setColumnCount(7);
    table->setHorizontalHeaderLabels({"Название", "Разработчик", "Версия", "Лицензия", "Год", "Обновление", "Рейтинг"});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    connect(table, &QTableWidget::cellClicked, this, &MainWindow::onCellClicked);
    mainLayout->addWidget(table, 1);

    QHBoxLayout* bar = new QHBoxLayout();
    searchEdit = new QLineEdit(this);
    searchEdit->setPlaceholderText("Поиск по названию...");
    connect(searchEdit, &QLineEdit::returnPressed, this, &MainWindow::onSearch);

    QPushButton* searchBtn = new QPushButton("Поиск", this);
    QPushButton* filterBtn = new QPushButton("Фильтр", this);
    QPushButton* addBtn = new QPushButton("Добавить", this);
    QPushButton* editBtn = new QPushButton("Изменить", this);
    QPushButton* delBtn = new QPushButton("Удалить", this);
    QPushButton* statsBtn = new QPushButton("Статистика", this);

    connect(searchBtn, &QPushButton::clicked, this, &MainWindow::onSearch);
    connect(filterBtn, &QPushButton::clicked, this, &MainWindow::onFilter);
    connect(addBtn, &QPushButton::clicked, this, &MainWindow::onAdd);
    connect(editBtn, &QPushButton::clicked, this, &MainWindow::onEdit);
    connect(delBtn, &QPushButton::clicked, this, &MainWindow::onDelete);
    connect(statsBtn, &QPushButton::clicked, this, &MainWindow::onShowStats);

    bar->addWidget(searchEdit, 1);
    bar->addWidget(searchBtn);
    bar->addWidget(filterBtn);
    bar->addWidget(addBtn);
    bar->addWidget(editBtn);
    bar->addWidget(delBtn);
    bar->addStretch();
    bar->addWidget(statsBtn);
    mainLayout->addLayout(bar);

    statusLabel = new QLabel("Записей в списке: 0", this);
    mainLayout->addWidget(statusLabel);
}

void MainWindow::reloadTable() {
    try {
        mainStorage.createEmptyIfNotExists();
        filteredStorage.createEmptyIfNotExists();
        allRecords = mainStorage.readAll();
        onApplySort();
    } catch (const exception& error) {
        QMessageBox::critical(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::fillTable(const vector<AntivirusRecord>& list) {
    displayedRecords = list;
    table->setRowCount(0);

    for (size_t idx = 0; idx < list.size(); idx++) {
        int row = table->rowCount();
        table->insertRow(row);
        bool outdated = isOutdated(list[idx], maxAgeDays);
        QBrush bg = outdated ? QBrush(QColor(110, 40, 40)) : QBrush();

        int origIdx = -1;
        for (size_t k = 0; k < allRecords.size(); k++) {
            if (allRecords[k].getName() == list[idx].getName() &&
                allRecords[k].getVendor() == list[idx].getVendor() &&
                allRecords[k].getVersion() == list[idx].getVersion() &&
                allRecords[k].getUpdateDate() == list[idx].getUpdateDate()) {
                origIdx = (int)k;
                break;
            }
        }
        QTableWidgetItem* nameItem = new QTableWidgetItem(QString::fromStdString(list[idx].getName()));
        nameItem->setData(Qt::UserRole, origIdx);

        QTableWidgetItem* ratingItem = new QTableWidgetItem(QString::number(list[idx].calculateTotalRating(), 'f', 1));
        ratingItem->setTextAlignment(Qt::AlignCenter);

        QList<QTableWidgetItem*> cols = {
            nameItem,
            new QTableWidgetItem(QString::fromStdString(list[idx].getVendor())),
            new QTableWidgetItem(QString::fromStdString(list[idx].getVersion())),
            new QTableWidgetItem(QString::fromStdString(AntivirusRecord::licenseTypeToString(list[idx].getLicenseType()))),
            new QTableWidgetItem(QString::number(list[idx].getReleaseYear())),
            new QTableWidgetItem(QString::fromStdString(list[idx].getUpdateDate())),
            ratingItem
        };
        for (int col = 0; col < cols.size(); col++) {
            if (outdated) cols[col]->setBackground(bg);
            table->setItem(row, col, cols[col]);
        }
    }
}

int MainWindow::getSelectedIndex() const {
    int row = table->currentRow();
    if (row < 0) return -1;
    QTableWidgetItem* first = table->item(row, 0);
    return (first == nullptr) ? -1 : first->data(Qt::UserRole).toInt();
}

QString MainWindow::buildShortDescription(const AntivirusRecord& rec) const {
    return makeRecordDescription(rec, maxAgeDays);
}

void MainWindow::onCellClicked(int row, int column) {
    if (column != 0 || row < 0 || (size_t)row >= displayedRecords.size()) return;
    const AntivirusRecord& rec = displayedRecords[(size_t)row];
    QMessageBox::information(this, "Описание: " + QString::fromStdString(rec.getName()), buildShortDescription(rec));
}

void MainWindow::onAdd() {
    RecordDialog dlg(this);
    if (dlg.exec() != QDialog::Accepted) return;
    try {
        mainStorage.appendRecord(uiToRecord(dlg.getItem()));
        reloadTable();
        QMessageBox::information(this, "Готово", "Запись добавлена.");
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onEdit() {
    int idx = getSelectedIndex();
    if (idx < 0 || (size_t)idx >= allRecords.size()) {
        QMessageBox::information(this, "Внимание", "Выберите запись для изменения.");
        return;
    }
    if (QMessageBox::question(this, "Подтверждение", "Изменить выбранную запись?") != QMessageBox::Yes) return;

    RecordDialog dlg(this);
    dlg.setItem(recordToUi(allRecords[(size_t)idx]));
    if (dlg.exec() != QDialog::Accepted) return;

    try {
        if (mainStorage.updateRecordAt((size_t)idx, uiToRecord(dlg.getItem()))) {
            reloadTable();
            QMessageBox::information(this, "Готово", "Запись изменена.");
        }
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onDelete() {
    int idx = getSelectedIndex();
    if (idx < 0 || (size_t)idx >= allRecords.size()) {
        QMessageBox::information(this, "Внимание", "Выберите запись для удаления");
        return;
    }
    if (QMessageBox::question(this, "Подтверждение", "Удалить выбранную запись?") != QMessageBox::Yes) return;

    try {
        if (mainStorage.deleteRecordAt((size_t)idx)) {
            reloadTable();
            QMessageBox::information(this, "Готово", "Запись удалена");
        }
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onSearch() {
    QString qName = searchEdit->text().trimmed();
    if (qName.isEmpty()) {
        QMessageBox::information(this, "Поиск", "Введите название для поиска");
        return;
    }
    try {
        vector<AntivirusRecord> matches;
        for (size_t i = 0; i < allRecords.size(); i++) {
            QString name = QString::fromStdString(allRecords[i].getName());
            if (name.contains(qName, Qt::CaseInsensitive)) {
                matches.push_back(allRecords[i]);
            }
        }
        if (matches.empty()) {
            QMessageBox::information(this, "Поиск", "Ничего не найдено");
            return;
        }
        if (matches.size() == 1) {
            QMessageBox::information(this, "Найдено", buildShortDescription(matches[0]));
        } else {
            QString text = "Найдено записей: " + QString::number((int)matches.size()) + "\n\n";
            for (size_t i = 0; i < matches.size(); i++) {
                text += QString::number((int)i + 1) + ". " +
                    QString::fromStdString(matches[i].getName()) +
                    " (" + QString::fromStdString(matches[i].getVendor()) + ")\n";
            }
            QMessageBox::information(this, "Результаты поиска", text);
        }
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onFilter() {
    FilterParams params;
    if (!askFilterParams(params, this)) return;
    try {
        vector<AntivirusRecord> all = mainStorage.readAll();
        vector<AntivirusRecord> filtered = filterRecords(all, params);
        fillTable(filtered);
        statusLabel->setText("Отфильтровано: " + QString::number((int)filtered.size()) + " из " + QString::number((int)all.size()));
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка фильтрации", QString::fromStdString(error.what()));
    }
}

void MainWindow::onApplySort() {
    vector<AntivirusRecord> sorted = sortRecords(allRecords, sortFieldCombo->currentData().toInt(), sortOrderCombo->currentData().toBool());
    fillTable(sorted);
    statusLabel->setText("Записей в списке: " + QString::number((int)sorted.size()));
}

void MainWindow::onResetSort() {
    searchEdit->clear();
    sortFieldCombo->setCurrentIndex(0);
    sortOrderCombo->setCurrentIndex(0);
    onApplySort();
}

void MainWindow::onCheckActualDates() {
    onApplySort();
    QStringList oldList;
    for (size_t i = 0; i < allRecords.size(); i++) {
        if (isOutdated(allRecords[i], maxAgeDays)) {
            oldList << QString::fromStdString(allRecords[i].getName()) + " (" + QString::fromStdString(allRecords[i].getUpdateDate()) + ", " +
                QString::number(daysSinceDate(allRecords[i].getUpdateDate())) + " дн.)";
        }
    }
    if (oldList.isEmpty()) {
        QMessageBox::information(this, "Проверка актуальности", "Все записи актуальны.");
    } else {
        QMessageBox::warning(this, "Устаревшие базы", "Найдено (" + QString::number(oldList.size()) + "):\n\n" + oldList.join("\n"));
    }
}

void MainWindow::onExportSecondFile() {
    try {
        size_t count = exportHighRateCom(mainStorage, filteredStorage);
        QMessageBox::information(this, "2-й файл", "Записано объектов: " + QString::number((int)count) +
            "\n\nУсловия отбора: коммерческая лицензия, итоговый рейтинг ≥ 8.0 ");
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}
void MainWindow::onViewSecondFile() {
    try {
        vector<AntivirusRecord> items = filteredStorage.readAll();
        if (items.empty()) {
            QMessageBox::information(this, "2-й файл", "Второй файл пуст.\n Условия отбора: коммерческая лицензия, итоговый рейтинг ≥ 8.0");
            return;
        }
        QString text = "Условия отбора: коммерческая лицензия, рейтинг ≥ 8.0\n\n";
        for (size_t i = 0; i < items.size(); i++) {
            text += QString::number((int)i + 1) + ". " + QString::fromStdString(items[i].getName()) +
                " – рейтинг " + QString::number(items[i].calculateTotalRating(), 'f', 1) + "\n";
        }
        QMessageBox::information(this, "Содержимое 2-го файла", text);
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onShowStats() {
    QMessageBox::information(this, "Статистика", makeStatsText(calcStats(allRecords, maxAgeDays)));
}

void MainWindow::onRegisterUser() {
    LoginDialog dlg(LOGIN_MODE_REGISTER, this);
    while (dlg.exec() == QDialog::Accepted) {
        try {
            auth.registerUser(dlg.getLogin().toStdString(), dlg.getPassword().toStdString());
            QMessageBox::information(this, "Регистрация", "Пользователь зарегистрирован.");
            return;
        } catch (const exception& error) {
            QMessageBox::warning(this, "Ошибка регистрации", QString::fromStdString(error.what()));
        }
    }
}

void MainWindow::onChangePassword() {
    QString oldPass, newPass;
    if (!askPasswordChange(currentUser, oldPass, newPass, this)) return;
    try {
        auth.changePassword(currentUser.toStdString(), oldPass.toStdString(), newPass.toStdString());
        QMessageBox::information(this, "Готово", "Пароль успешно изменён.");
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка смены пароля", QString::fromStdString(error.what()));
    }
}

void MainWindow::onExportCsv() {
    QString path = QFileDialog::getSaveFileName(this, "Экспорт в CSV", "catalog_export.csv", "CSV (*.csv)");
    if (path.isEmpty()) return;
    try {
        size_t count = exportToCsv(path.toStdString(), allRecords);
        QMessageBox::information(this, "Экспорт", "Выгружено записей: " + QString::number((int)count));
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка экспорта", QString::fromStdString(error.what()));
    }
}

void MainWindow::onImportCsv() {
    QString path = QFileDialog::getOpenFileName(this, "Импорт из CSV", "", "CSV (*.csv)");
    if (path.isEmpty()) return;
    try {
        vector<string> errors;
        size_t imported = importFromCsv(path.toStdString(), mainStorage, &errors);
        reloadTable();

        QString msg = "Импортировано записей: " + QString::number((int)imported);
        if (!errors.empty()) {
            msg += "\nОшибок: " + QString::number((int)errors.size()) + "\n";
            int showCount = min<int>((int)errors.size(), 5);
            for (int i = 0; i < showCount; i++) {
                msg += "• " + QString::fromStdString(errors[i]) + "\n";
            }
        }
        QMessageBox::information(this, "Импорт CSV", msg);
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка импорта", QString::fromStdString(error.what()));
    }
}