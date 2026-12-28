#include "MainWindow.h"
#include "LoginDialog.h"
#include "JsonSerializer.h"
#include "util/strings.h"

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
#include <QDateTime>
#include <QDir>
#include <QApplication>
#include <QProgressDialog>
#include <QClipboard>
#include <QKeySequence>

#include <fstream>
#include <algorithm>
#include <exception>

using namespace std;

static void appendHistoryLog(const QString& user, const QString& action, const QString& details) {
    ofstream out("data/history.log", ios::app);
    if (!out.is_open()) return;

    QString ts = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss");
    out << ts.toStdString() << " | " << user.toStdString() << " | " << action.toStdString() << " | " << details.toStdString() << "\n";
}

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
    
    QStringList platformsList;
    for (const auto& p : rec.getPlatforms()) platformsList << QString::fromStdString(p);
    item.platforms = platformsList.join(";");

    QStringList tagsList;
    for (const auto& t : rec.getTags()) tagsList << QString::fromStdString(t);
    item.tags = tagsList.join(";");

    item.url = QString::fromStdString(rec.getUrl());
    item.notes = QString::fromStdString(rec.getNotes());
    return item;
}

static AntivirusRecord uiToRecord(const AntivirusUiItem& item) {
    AntivirusRecord rec(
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
    rec.setUrl(item.url.toStdString());
    rec.setNotes(item.notes.toStdString());

    QStringList platformsList = item.platforms.split(';', Qt::SkipEmptyParts);
    vector<string> platforms;
    for (const QString& p : platformsList) platforms.push_back(p.trimmed().toStdString());
    rec.setPlatforms(platforms);

    QStringList tagsList = item.tags.split(';', Qt::SkipEmptyParts);
    vector<string> tags;
    for (const QString& t : tagsList) tags.push_back(t.trimmed().toStdString());
    rec.setTags(tags);

    return rec;
}

static QString makeRecordDescription(const AntivirusRecord& rec, int maxAgeDays) {
    QString desc = "«" + QString::fromStdString(rec.getName()) + "» (" + QString::fromStdString(rec.getVendor()) + ", v" +
        QString::fromStdString(rec.getVersion()) + ", " + QString::number(rec.getReleaseYear()) + " г.)\n";
        
    desc += "Лицензия: " + QString::fromStdString(AntivirusRecord::licenseTypeToString(rec.getLicenseType())) + "\n";
    desc += "Обновление баз: " + QString::fromStdString(rec.getUpdateDate());
    if (isOutdated(rec, maxAgeDays)) {
        int days = daysSinceDate(rec.getUpdateDate());
        if (days >= 0) {
            desc += " (устарели, прошло " + QString::number(days) + " дн.)\n\n";
        } else {
            desc += " (дата некорректна)\n\n";
        }
    } else {
        desc += " (актуальны)\n\n";
    }
    desc += "Защита: " + QString::number(rec.getScoreProtection(), 'f', 1) + " | Скорость: " + QString::number(rec.getScorePerformance(), 'f', 1) + "\n";
    desc += "Функции: " + QString::number(rec.getScoreFeatures(), 'f', 1) + " | Ложные тревоги: " + QString::number(rec.getScoreFalsePos(), 'f', 1) + "\n";
    desc += "Итоговый рейтинг: " + QString::number(rec.calculateTotalRating(), 'f', 1) + " / 10.0";
    QString url = QString::fromStdString(rec.getUrl());
    if (!url.isEmpty()) {
        desc += "\nСайт: " + url + "\n";
    }
    QStringList platforms;
    for (const auto& p : rec.getPlatforms()) platforms << QString::fromStdString(p);
    if (!platforms.isEmpty()) {
        desc += "Платформы: " + platforms.join(", ") + "\n";
    }

    QStringList tags;
    for (const auto& t : rec.getTags()) tags << QString::fromStdString(t);
    if (!tags.isEmpty()) {
        desc += "Теги: " + tags.join(", ") + "\n";
    }

    QString notes = QString::fromStdString(rec.getNotes());
    if (!notes.isEmpty()) {
        desc += "\nЗаметка:\n" + notes + "\n";
    }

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

    QComboBox* platformCombo = new QComboBox(&dlg);
    platformCombo->addItem("Любая платформа", "");
    platformCombo->addItem("Windows", "Windows");
    platformCombo->addItem("Linux", "Linux");
    platformCombo->addItem("macOS", "macOS");

    QLineEdit* tagEdit = new QLineEdit(&dlg);
    tagEdit->setPlaceholderText("Тег содержит...");

    form->addRow("Платформа:", platformCombo);
    form->addRow("Тег:", tagEdit);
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
    outParams.platform = platformCombo->currentData().toString().toStdString();
    outParams.tag = tagEdit->text().trimmed().toStdString();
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
            QMessageBox::warning(&dlg, "Проверка", "Заполните старый и новый пароль");
            return;
        }
        if (newEdit->text().size() < 6) {
            QMessageBox::warning(&dlg, "Проверка", "Новый пароль должен быть не короче 6 символов");
            return;
        }
        if (newEdit->text() != repEdit->text()) {
            QMessageBox::warning(&dlg, "Проверка", "Новые пароли не совпадают");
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

MainWindow::MainWindow(BinaryStorage& mainFile, BinaryStorage& filteredFile, AuthManager& authManager, const QString& userName, int role, QWidget* parent)
        : QMainWindow(parent), role(role), mainStorage(mainFile), filteredStorage(filteredFile), auth(authManager), currentUser(userName), maxAgeDays(365) {
    QString roleName = (role == ADMIN) ? "Администратор" : "Читатель";
    setWindowTitle("Справочник антивирусов – " + currentUser + " (" + roleName + ")");
    setupUi();
    reloadTable();
}

void MainWindow::setupUi() {
    resize(1040, 580);
    // у читетеля доступен экспорт, статистика, поиск, фильтр, сортировка
    bool adminAccess = isAdmin();
    QMenu* fileMenu = menuBar()->addMenu("Файл");
    QAction* registerUserAction = fileMenu->addAction("Зарегистрировать пользователя");
    registerUserAction->setEnabled(adminAccess);
    connect(registerUserAction, &QAction::triggered, this, &MainWindow::onRegisterUser);
    
    connect(fileMenu->addAction("Сменить пароль"), &QAction::triggered, this, &MainWindow::onChangePassword);
    fileMenu->addSeparator();
    connect(fileMenu->addAction("Экспорт в CSV"), &QAction::triggered, this, &MainWindow::onExportCsv);

    QAction* importCsvAction = fileMenu->addAction("Импорт из CSV");
    importCsvAction->setEnabled(adminAccess);
    connect(importCsvAction, &QAction::triggered, this, &MainWindow::onImportCsv);

    connect(fileMenu->addAction("Обновить из файла"), &QAction::triggered, this, &MainWindow::reloadTable);
    fileMenu->addSeparator();
    connect(fileMenu->addAction("Выход"), &QAction::triggered, this, &QWidget::close);

    QMenu* recMenu = menuBar()->addMenu("Записи");
    QAction* addAction = recMenu->addAction("Добавить");
    QAction* editAction = recMenu->addAction("Изменить");
    QAction* deleteAction = recMenu->addAction("Удалить");
    addAction->setEnabled(adminAccess);
    editAction->setEnabled(adminAccess);
    deleteAction->setEnabled(adminAccess);
    connect(addAction, &QAction::triggered, this, &MainWindow::onAdd);
    connect(editAction, &QAction::triggered, this, &MainWindow::onEdit);
    connect(deleteAction, &QAction::triggered, this, &MainWindow::onDelete);

    connect(recMenu->addAction("Поиск"), &QAction::triggered, this, &MainWindow::onSearch);
    connect(recMenu->addAction("Фильтр"), &QAction::triggered, this, &MainWindow::onFilter);

    QMenu* opsMenu = menuBar()->addMenu("Операции");
    connect(opsMenu->addAction("Проверить актуальность баз"), &QAction::triggered, this, &MainWindow::onCheckActualDates);

    QAction* exportSecondAction = opsMenu->addAction("Сформировать 2-й файл");
    exportSecondAction->setEnabled(adminAccess);
    connect(exportSecondAction, &QAction::triggered, this, &MainWindow::onExportSecondFile);

    QAction *exportSecondCsvAct = opsMenu->addAction("Экспорт 2-го файла в CSV");
    connect(exportSecondCsvAct, &QAction::triggered, this, &MainWindow::onExportSecondFileCsv);

    connect(opsMenu->addAction("Показать 2-й файл"), &QAction::triggered, this, &MainWindow::onViewSecondFile);
    connect(opsMenu->addAction("Статистика"), &QAction::triggered, this, &MainWindow::onShowStats);
    connect(opsMenu->addAction("Сравнить записи"), &QAction::triggered, this, &MainWindow::onCompare);

    fileMenu->addSeparator();
    connect(fileMenu->addAction("Экспорт в JSON"), &QAction::triggered, this, &MainWindow::onExportJson);

    QAction* importJsonAction = fileMenu->addAction("Импорт из JSON");
    importJsonAction->setEnabled(adminAccess);
    connect(importJsonAction, &QAction::triggered, this, &MainWindow::onImportJson);

    QAction* importFolderAction = fileMenu->addAction("Импорт папки (JSON+CSV)");
    importFolderAction->setEnabled(adminAccess);
    connect(importFolderAction, &QAction::triggered, this, &MainWindow::onImportFolder);

    QMenu* helpMenu = menuBar()->addMenu("Справка");
    connect(helpMenu->addAction("О программе"), &QAction::triggered, this, [this]() {
        QString roleName = (role == ADMIN) ? "Администратор" : "Читатель";
        QString roleDesc = (role == ADMIN) ? "Полный доступ: добавление, изменение, удаление, импорт, сверка" : "Только просмотр, поиск, фильтр, экспорт и сверка";
        QMessageBox::information(this, "О программе", 
            "Справочник (учетный перечень) антивирусных программ\n\n"
            "Каталог: " + QString::fromStdString(mainStorage.getFilePath()) + "\n"
            "Пользователи: data/users.bin\n"
            "Второй файл: data/filtered.bin\n"
            "Журнал действий: data/history.log\n\n"
            "Пользователь: " + currentUser + " (" + roleName + ")\n"
            "Права: " + roleDesc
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
            "• CSV: разделитель «;», колонки Название;Разработчик;Версия;Дата обновления;Лицензия;Год выпуска;Защита;Скорость;Функции;Ложные тревоги;URL;Заметки;Платформы;Теги."
        );
    });

    connect(opsMenu->addAction("Сверка с эталоном"), &QAction::triggered, this, &MainWindow::onVerifyAgainstReference);
    connect(fileMenu->addAction("Журнал действий"), &QAction::triggered, this, &MainWindow::onShowHistory);
    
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
    table->setColumnCount(8);
    table->setHorizontalHeaderLabels({"Название", "Разработчик", "Версия", "Лицензия", "Год", "Обновление", "Рейтинг", "Теги"});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(false);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    connect(table, &QTableWidget::cellClicked, this, &MainWindow::onCellClicked);
    table->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        if (!table->itemAt(pos)) return;
        QMenu menu(this);
        menu.addAction("Редактировать", this, &MainWindow::onEdit);
        menu.addAction("Удалить", this, &MainWindow::onDelete);
        menu.addAction("Сравнить", this, &MainWindow::onCompare);
        menu.addSeparator();
        menu.addAction("Копировать название", this, [this]() {
            int row = table->currentRow();
            if (row >= 0 && table->item(row, 0))
                QApplication::clipboard()->setText(table->item(row, 0)->text());
        });
        menu.exec(table->viewport()->mapToGlobal(pos));
    });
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
    QPushButton* compareBtn = new QPushButton("Сравнить", this);
    QPushButton* statsBtn = new QPushButton("Статистика", this);

    addBtn->setEnabled(adminAccess);
    editBtn->setEnabled(adminAccess);
    delBtn->setEnabled(adminAccess);

    if (!adminAccess) {
        addBtn->setToolTip("Требуются права администратора");
        editBtn->setToolTip("Требуются права администратора");
        delBtn->setToolTip("Требуются права администратора");
    }
    connect(searchBtn, &QPushButton::clicked, this, &MainWindow::onSearch);
    connect(filterBtn, &QPushButton::clicked, this, &MainWindow::onFilter);
    connect(addBtn, &QPushButton::clicked, this, &MainWindow::onAdd);
    connect(editBtn, &QPushButton::clicked, this, &MainWindow::onEdit);
    connect(delBtn, &QPushButton::clicked, this, &MainWindow::onDelete);
    connect(compareBtn, &QPushButton::clicked, this, &MainWindow::onCompare);
    connect(statsBtn, &QPushButton::clicked, this, &MainWindow::onShowStats);

    bar->addWidget(searchEdit, 1);
    bar->addWidget(searchBtn);
    bar->addWidget(filterBtn);
    bar->addWidget(addBtn);
    bar->addWidget(editBtn);
    bar->addWidget(delBtn);
    bar->addWidget(compareBtn);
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
        int outdated = 0;
        for (const auto& r : allRecords) if (isOutdated(r, maxAgeDays)) outdated++;
        statusLabel->setText(QString("Записей: %1 | Устаревших: %2 | Пользователь: %3 (%4)").arg((int)allRecords.size()).arg(outdated).arg(currentUser).arg(role));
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
        QString key = QString::fromStdString(list[idx].getName()) + "|" + QString::fromStdString(list[idx].getVersion());
        bool mismatch = mismatchKeys.contains(key);
        bool outdated = isOutdated(list[idx], maxAgeDays);
        QBrush bg = mismatch ? QBrush(QColor(110, 90, 40)) : (outdated ? QBrush(QColor(110, 40, 40)) : QBrush());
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

        QStringList tagList;
        for (const auto& t : list[idx].getTags()) tagList << QString::fromStdString(t);
        QString tagsStr = tagList.join(", ");

        QList<QTableWidgetItem*> cols = {
            nameItem,
            new QTableWidgetItem(QString::fromStdString(list[idx].getVendor())),
            new QTableWidgetItem(QString::fromStdString(list[idx].getVersion())),
            new QTableWidgetItem(QString::fromStdString(AntivirusRecord::licenseTypeToString(list[idx].getLicenseType()))),
            new QTableWidgetItem(QString::number(list[idx].getReleaseYear())),
            new QTableWidgetItem(QString::fromStdString(list[idx].getUpdateDate())),
            ratingItem,
            new QTableWidgetItem(tagsStr)
        };
        for (int col = 0; col < cols.size(); col++) {
            if (outdated || mismatch) cols[col]->setBackground(bg);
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
        appendHistoryLog(currentUser, "ADD", dlg.getItem().name);
        QMessageBox::information(this, "Готово", "Запись добавлена");
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onEdit() {
    int idx = getSelectedIndex();
    if (idx < 0 || (size_t)idx >= allRecords.size()) {
        QMessageBox::information(this, "Внимание", "Выберите запись для изменения");
        return;
    }
    if (QMessageBox::question(this, "Подтверждение", "Изменить выбранную запись?") != QMessageBox::Yes) return;

    RecordDialog dlg(this);
    dlg.setItem(recordToUi(allRecords[(size_t)idx]));
    if (dlg.exec() != QDialog::Accepted) return;

    try {
        if (mainStorage.updateRecordAt((size_t)idx, uiToRecord(dlg.getItem()))) {
            reloadTable();
            appendHistoryLog(currentUser, "EDIT", dlg.getItem().name);
            QMessageBox::information(this, "Готово", "Запись изменена");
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
            QString deletedName = QString::fromStdString(allRecords[(size_t)idx].getName());
            reloadTable();
            appendHistoryLog(currentUser, "DELETE", deletedName);
            QMessageBox::information(this, "Готово", "Запись удалена");
        }
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onSearch() {
    QString qName = searchEdit->text().trimmed();
    if (qName.isEmpty()) {
        onApplySort();
        return;
    }
    vector<AntivirusRecord> matches;
    for (size_t i = 0; i < allRecords.size(); i++) {
       QString name = QString::fromStdString(allRecords[i].getName());
        QString vendor = QString::fromStdString(allRecords[i].getVendor());
        QString tags = QString::fromStdString(joinBySemicolon(allRecords[i].getTags()));
        QString notes = QString::fromStdString(allRecords[i].getNotes());
        if (name.contains(qName, Qt::CaseInsensitive) || vendor.contains(qName, Qt::CaseInsensitive) || tags.contains(qName, Qt::CaseInsensitive) ||
                notes.contains(qName, Qt::CaseInsensitive)) {
            matches.push_back(allRecords[i]);
        }
    }
    fillTable(matches);
    statusLabel->setText("Найдено: " + QString::number((int)matches.size()) + " из " + QString::number((int)allRecords.size()));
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
    int outdated = 0;
    for (const auto& r : allRecords) if (isOutdated(r, maxAgeDays)) outdated++;
    QString roleName = (role == ADMIN) ? "Администратор" : "Читатель";
    statusLabel->setText(QString("Записей: %1 | Устаревших: %2 | Пользователь: %3 (%4)").arg((int)allRecords.size()).arg(outdated).arg(currentUser).arg(roleName));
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
    for (size_t i = 0; i < allRecords.size(); ++i) {
        if (isOutdated(allRecords[i], maxAgeDays)) {
            int days = daysSinceDate(allRecords[i].getUpdateDate());
            QString daysText = (days >= 0) ? QString::number(days) + " дн." : "дата некорректна";
            oldList << QString::fromStdString(allRecords[i].getName()) + " (" + QString::fromStdString(allRecords[i].getUpdateDate()) + ", " + daysText + ")";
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
        appendHistoryLog(currentUser, "EXPORT_FILTERED_BIN", "data/filtered.bin (" + QString::number((int)count) + ")");
        QMessageBox::information(
            this,
            "Формирование 2-го файла",
            "Сформировано записей (коммерческая лицензия, рейтинг ≥ 8.0): " + QString::number((int)count)
        );
    } catch (const exception& error) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(error.what()));
    }
}

void MainWindow::onExportSecondFileCsv() {
    try {
        vector<AntivirusRecord> items = filteredStorage.readAll();
        if (items.empty()) {
            QMessageBox::information(this, "Экспорт 2-го файла", "Второй файл пуст, выгружать нечего");
            return;
        }
        QString path = QFileDialog::getSaveFileName(this, "Экспорт 2-го файла в CSV", "filtered_catalog.csv", "CSV files (*.csv);;All files (*)");
        if (path.isEmpty()) return;

        size_t exported = exportToCsv(path.toStdString(), items);
        appendHistoryLog(currentUser, "EXPORT_FILTERED_CSV", path + " (" + QString::number((int)exported) + ")");
        QMessageBox::information(this, "Экспорт завершён", "Выгружено записей из 2-го файла: " + QString::number((int)exported));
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
        for (size_t i = 0; i < items.size(); ++i) {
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
    if (!isAdmin()) {
        QMessageBox::warning(this, "Нет доступа", "Регистрировать пользователей может только администратор");
        return;
    }
    LoginDialog dlg(LOGIN_MODE_REGISTER, true, this);
    while (dlg.exec() == QDialog::Accepted) {
        try {
            auth.registerUser(dlg.getLogin().toStdString(), dlg.getPassword().toStdString(), dlg.getUserRole());
            QString roleName = (dlg.getUserRole() == ADMIN) ? "Администратор" : "Читатель";
            QMessageBox::information(this, "Регистрация", "Пользователь зарегистрирован.\nРоль: " + roleName);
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
        appendHistoryLog(currentUser, "IMPORT_CSV", path + " (+" + QString::number((int)imported) + ")");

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

void MainWindow::onCompare() {
    if (displayedRecords.size() < 2) {
        QMessageBox::information(this, "Сравнение", "Нужно минимум 2 записи");
        return;
    }
    QDialog pickDlg(this);
    pickDlg.setWindowTitle("Выбор для сравнения");
    QVBoxLayout* pickLayout = new QVBoxLayout(&pickDlg);

    QComboBox* box1 = new QComboBox(&pickDlg);
    QComboBox* box2 = new QComboBox(&pickDlg);
    for (size_t i = 0; i < displayedRecords.size(); i++) {
        QString label = QString::fromStdString(displayedRecords[i].getName()) + " (v" + QString::fromStdString(displayedRecords[i].getVersion()) + ")";
        box1->addItem(label, (int)i);
        box2->addItem(label, (int)i);
    }
    int cur = table->currentRow();
    if (cur >= 0 && (size_t)cur < displayedRecords.size()) {
        box1->setCurrentIndex(cur);
        box2->setCurrentIndex(cur == 0 ? 1 : 0);
    } else {
        box2->setCurrentIndex(1);
    }
    pickLayout->addWidget(new QLabel("Первый:", &pickDlg));
    pickLayout->addWidget(box1);
    pickLayout->addWidget(new QLabel("Второй:", &pickDlg));
    pickLayout->addWidget(box2);

    QPushButton* okBtn = new QPushButton("Сравнить", &pickDlg);
    connect(okBtn, &QPushButton::clicked, &pickDlg, &QDialog::accept);
    pickLayout->addWidget(okBtn);

    if (pickDlg.exec() != QDialog::Accepted) return;

    int choice1 = box1->currentData().toInt();
    int choice2 = box2->currentData().toInt();
    if (choice1 == choice2) {
        QMessageBox::information(this, "Сравнение", "Выберите два разных антивируса.");
        return;
    }
    const AntivirusRecord& var1 = displayedRecords[(size_t)choice1];
    const AntivirusRecord& var2 = displayedRecords[(size_t)choice2];

    QDialog dlg(this);
    dlg.setWindowTitle("Сравнение антивирусов");
    dlg.resize(620, 380);
    QVBoxLayout* layout = new QVBoxLayout(&dlg);

    QTableWidget* compare = new QTableWidget(&dlg);
    compare->setColumnCount(3);
    compare->setHorizontalHeaderLabels({"Критерий", QString::fromStdString(var1.getName()), QString::fromStdString(var2.getName())});
    compare->setEditTriggers(QAbstractItemView::NoEditTriggers);
    compare->horizontalHeader()->setStretchLastSection(true);
    compare->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);

    QBrush winBg(QColor(46, 107, 79));

    const int rowsCount = 9;
    compare->setRowCount(rowsCount);

    QString labels[rowsCount] = {"Разработчик", "Версия", "Год выпуска", "Обновление баз","Защита", "Скорость", "Функции", "Ложные тревоги", "Рейтинг"};
    QString val1[rowsCount] = {
        QString::fromStdString(var1.getVendor()),
        QString::fromStdString(var1.getVersion()),
        QString::number(var1.getReleaseYear()),
        QString::fromStdString(var1.getUpdateDate()),
        QString::number(var1.getScoreProtection(), 'f', 1),
        QString::number(var1.getScorePerformance(), 'f', 1),
        QString::number(var1.getScoreFeatures(), 'f', 1),
        QString::number(var1.getScoreFalsePos(), 'f', 1),
        QString::number(var1.calculateTotalRating(), 'f', 1)
    };
    QString val2[rowsCount] = {
        QString::fromStdString(var2.getVendor()),
        QString::fromStdString(var2.getVersion()),
        QString::number(var2.getReleaseYear()),
        QString::fromStdString(var2.getUpdateDate()),
        QString::number(var2.getScoreProtection(), 'f', 1),
        QString::number(var2.getScorePerformance(), 'f', 1),
        QString::number(var2.getScoreFeatures(), 'f', 1),
        QString::number(var2.getScoreFalsePos(), 'f', 1),
        QString::number(var2.calculateTotalRating(), 'f', 1)
    };

    // -1 не подсвечивать, 1 больше лучше
    int mode[rowsCount] = { -1, -1, 1, -1, 1, 1, 1, 1, 1 };
    double num1[rowsCount] = {
        0, 0, (double)var1.getReleaseYear(), 0,
        var1.getScoreProtection(), var1.getScorePerformance(), var1.getScoreFeatures(),
        var1.getScoreFalsePos(), var1.calculateTotalRating()
    };
    double num2[rowsCount] = {
        0, 0, (double)var2.getReleaseYear(), 0,
        var2.getScoreProtection(), var2.getScorePerformance(), var2.getScoreFeatures(),
        var2.getScoreFalsePos(), var2.calculateTotalRating()
    };

    for (int row = 0; row < rowsCount; row++) {
        compare->setItem(row, 0, new QTableWidgetItem(labels[row]));
        QTableWidgetItem* item1 = new QTableWidgetItem(val1[row]);
        QTableWidgetItem* item2 = new QTableWidgetItem(val2[row]);

        if (mode[row] == 1) {
            if (num1[row] > num2[row]) item1->setBackground(winBg);
            else if (num2[row] > num1[row]) item2->setBackground(winBg);
        } else if (mode[row] == 2) {
            if (num1[row] < num2[row]) item1->setBackground(winBg);
            else if (num2[row] < num1[row]) item2->setBackground(winBg);
        }
        compare->setItem(row, 1, item1);
        compare->setItem(row, 2, item2);
    }
    layout->addWidget(compare);

    QPushButton* closeBtn = new QPushButton("Закрыть", &dlg);
    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    layout->addWidget(closeBtn);

    dlg.exec();
}

void MainWindow::onExportJson() {
    QString path = QFileDialog::getSaveFileName(this, "Экспорт в JSON", "catalog_export.json", "JSON (*.json)");
    if (path.isEmpty()) return;
    try {
        JsonSerializer::exportToFile(path.toStdString(), allRecords);
        appendHistoryLog(currentUser, "EXPORT_JSON", path);
        QMessageBox::information(this, "Экспорт", "Выгружено записей: " + QString::number((int)allRecords.size()));
    } catch (const exception& err) {
        QMessageBox::warning(this, "Ошибка экспорта", QString::fromStdString(err.what()));
    }
}

void MainWindow::onImportJson() {
    QString path = QFileDialog::getOpenFileName(this, "Импорт из JSON", "", "JSON (*.json)");
    if (path.isEmpty()) return;

    vector<string> errors;
    try {
        vector<AntivirusRecord> batch = JsonSerializer::importFromFile(path.toStdString(), &errors);
        vector<AntivirusRecord> existing = mainStorage.readAll();
        size_t imported = 0;
        for (const auto& rec : batch) {
            bool dup = false;
            for (const auto& e : existing) {
                if (e.getName() == rec.getName() && e.getVendor() == rec.getVendor() && e.getVersion() == rec.getVersion()) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            try {
                mainStorage.appendRecord(rec);
                existing.push_back(rec);
                imported++;
            } catch (const exception& err) {
                errors.push_back(rec.getName() + ": " + err.what());
            }
        }
        reloadTable();
        appendHistoryLog(currentUser, "IMPORT_JSON", path + " (+" + QString::number((int)imported) + ")");

        QString msg = "Импортировано записей: " + QString::number((int)imported);
        if (!errors.empty()) {
            msg += "\nОшибок: " + QString::number((int)errors.size()) + "\n";
            for (int i = 0; i < min<int>((int)errors.size(), 5); ++i)
                msg += "• " + QString::fromStdString(errors[i]) + "\n";
        }
        QMessageBox::information(this, "Импорт JSON", msg);
    } catch (const exception& err) {
        QMessageBox::warning(this, "Ошибка импорта", QString::fromStdString(err.what()));
    }
}

void MainWindow::onImportFolder() {
    QString folder = QFileDialog::getExistingDirectory(this, "Папка с файлами");
    if (folder.isEmpty()) return;

    QProgressDialog progress("Импорт...", "Отмена", 0, 100, this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);

    BatchImportResult res;
    try {
        res = importFolder(folder.toStdString(), mainStorage, [&](int done, int total) {
                progress.setValue(total > 0 ? done * 100 / total : 100); QApplication::processEvents();
            });
    } catch (const exception& err) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(err.what()));
        return;
    }
    progress.close();
    reloadTable();

    QString msg = "Файлов обработано: " + QString::number((int)res.filesProcessed) + "\n";
    msg += "Записей импортировано: " + QString::number((int)res.recordsImported) + "\n";
    msg += "Пропущено дубликатов: " + QString::number((int)res.recordsSkipped);
    if (!res.errors.empty()) {
        msg += "\nОшибок: " + QString::number((int)res.errors.size()) + "\n";
        for (int i = 0; i < min<int>((int)res.errors.size(), 8); ++i)
            msg += "• " + QString::fromStdString(res.errors[i]) + "\n";
    }
    QMessageBox::information(this, "Импорт папки", msg);
}

void MainWindow::onVerifyAgainstReference() {
    QString refPath = QFileDialog::getOpenFileName(this, "Выберите эталонный JSON", "data/reference.json", "JSON (*.json)");
    if (refPath.isEmpty()) return;

    vector<AntivirusRecord> reference;
    try {
        vector<string> errors;
        reference = JsonSerializer::importFromFile(refPath.toStdString(), &errors);
        if (!errors.empty()) {
            QString msg = "В эталоне есть ошибки (" + QString::number((int)errors.size()) + "):\n";
            for (int i = 0; i < min<int>((int)errors.size(), 3); ++i)
                msg += "• " + QString::fromStdString(errors[i]) + "\n";
            QMessageBox::warning(this, "Эталон", msg);
        }
    } catch (const exception& err) {
        QMessageBox::warning(this, "Ошибка", QString::fromStdString(err.what()));
        return;
    }
    // поиск индекса в векторе по name+vendor+version
    auto findIndex = [](const vector<AntivirusRecord>& vec, const string& name, const string& vendor, const string& version) -> int {
        for (size_t i = 0; i < vec.size(); ++i) {
            if (vec[i].getName() == name && vec[i].getVendor() == vendor && vec[i].getVersion() == version) return (int)i;
        }
        return -1;
    };
    QDialog dlg(this);
    dlg.setWindowTitle("Проверка достоверности");
    dlg.resize(780, 560);
    QVBoxLayout* layout = new QVBoxLayout(&dlg);

    QLabel* summaryLabel = new QLabel("", &dlg);
    layout->addWidget(summaryLabel);

    QTableWidget* table = new QTableWidget(&dlg);
    table->setColumnCount(4);
    table->setHorizontalHeaderLabels({"Запись", "Поле", "У нас", "В эталоне"});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(table, 1);

    QBrush mismatchBg(QColor(110, 40, 40));
    QBrush missingBg(QColor(110, 90, 40));

    VerificationReport report;

    auto rebuild = [&]() { // пересчитать отчет, подсветку основной таблицы и таблицу диалога
        report = verifyAgainstReference(allRecords, reference);
        
        mismatchKeys.clear(); // обновить подсветку
        for (const auto& mm : report.mismatches) {
            mismatchKeys << QString::fromStdString(mm.name) + "|" + QString::fromStdString(mm.version);
        }
        for (const auto& rec : allRecords) {
            QString expected = QString::fromStdString(rec.getName()) + " v" + QString::fromStdString(rec.getVersion());
            for (const auto& s : report.missingInReference) {
                if (QString::fromStdString(s) == expected) {
                    mismatchKeys << QString::fromStdString(rec.getName()) + "|" + QString::fromStdString(rec.getVersion());
                    break;
                }
            }
        }
        fillTable(displayedRecords);

        summaryLabel->setText(QString("Сверено: %1 | Совпадает: %2 | Расхождений: %3 | Нет в эталоне: %4 | Нет у нас: %5")
            .arg((int)report.totalChecked).arg((int)report.matched).arg((int)report.mismatches.size())
            .arg((int)report.missingInReference.size()).arg((int)report.missingInCatalog.size()));
        table->setRowCount(0); // таблица диалога
        int row = 0;

        for (const auto& mm : report.mismatches) {
            int ourIdx = findIndex(allRecords, mm.name, mm.vendor, mm.version);
            int refIdx = findIndex(reference, mm.name, mm.vendor, mm.version);
            for (const auto& f : mm.fields) {
                table->insertRow(row);
                QTableWidgetItem* nameItem = new QTableWidgetItem(QString::fromStdString(mm.name + " v" + mm.version));
                nameItem->setData(Qt::UserRole, ourIdx); // индекс в каталоге
                nameItem->setData(Qt::UserRole + 1, refIdx); // индекс в эталоне
                table->setItem(row, 0, nameItem);
                table->setItem(row, 1, new QTableWidgetItem(QString::fromStdString(f.field)));
                table->setItem(row, 2, new QTableWidgetItem(QString::fromStdString(f.ourValue)));
                table->setItem(row, 3, new QTableWidgetItem(QString::fromStdString(f.refValue)));
                for (int col = 0; col < 4; ++col) table->item(row, col)->setBackground(mismatchBg);
                row++;
            }
        }
        for (const auto& s : report.missingInReference) {
            table->insertRow(row);
            QTableWidgetItem* nameItem = new QTableWidgetItem(QString::fromStdString(s));
            nameItem->setData(Qt::UserRole, -1);
            nameItem->setData(Qt::UserRole + 1, -1);
            table->setItem(row, 0, nameItem);
            table->setItem(row, 1, new QTableWidgetItem("–"));
            table->setItem(row, 2, new QTableWidgetItem("есть"));
            table->setItem(row, 3, new QTableWidgetItem("нет в эталоне"));
            for (int col = 0; col < 4; ++col) table->item(row, col)->setBackground(missingBg);
            row++;
        }
        for (const auto& s : report.missingInCatalog) {
            table->insertRow(row);
            QTableWidgetItem* nameItem = new QTableWidgetItem(QString::fromStdString(s));
            nameItem->setData(Qt::UserRole, -1);
            nameItem->setData(Qt::UserRole + 1, -1);
            table->setItem(row, 0, nameItem);
            table->setItem(row, 1, new QTableWidgetItem("–"));
            table->setItem(row, 2, new QTableWidgetItem("нет у нас"));
            table->setItem(row, 3, new QTableWidgetItem("есть в эталоне"));
            for (int col = 0; col < 4; ++col) table->item(row, col)->setBackground(missingBg);
            row++;
        }
        if (row == 0) {
            table->setRowCount(1);
            table->setItem(0, 0, new QTableWidgetItem("Расхождений не найдено – все записи соответствуют эталону"));
            table->setSpan(0, 0, 1, 4);
        }
    };
    rebuild(); // первое построение

    QHBoxLayout* btns = new QHBoxLayout();
    QPushButton* acceptBtn = new QPushButton("Принять эталон для выбранной", &dlg);
    QPushButton* closeBtn = new QPushButton("Закрыть", &dlg);
    acceptBtn->setEnabled(false);
    btns->addStretch();
    btns->addWidget(acceptBtn);
    btns->addWidget(closeBtn);
    layout->addLayout(btns);
    QObject::connect(table, &QTableWidget::itemSelectionChanged, &dlg, [&]() { // активация кнопки по выделению
        int r = table->currentRow();
        bool canAccept = false;
        if (r >= 0) {
            QTableWidgetItem* it = table->item(r, 0);
            if (it) {
                int ourIdx = it->data(Qt::UserRole).toInt();
                int refIdx = it->data(Qt::UserRole + 1).toInt();
                canAccept = (ourIdx >= 0 && refIdx >= 0);
            }
        }
        acceptBtn->setEnabled(canAccept);
    });
    QObject::connect(acceptBtn, &QPushButton::clicked, &dlg, [&]() { // принять эталон
        int r = table->currentRow();
        if (r < 0) return;
        QTableWidgetItem* it = table->item(r, 0);
        if (!it) return;
        int ourIdx = it->data(Qt::UserRole).toInt();
        int refIdx = it->data(Qt::UserRole + 1).toInt();
        if (ourIdx < 0 || refIdx < 0) {
            QMessageBox::information(&dlg, "Принять эталон", "Для этой строки нет пары «наша запись <-> эталон» – принимать нечего.");
            return;
        }
        try {
            if (mainStorage.updateRecordAt((size_t)ourIdx, reference[(size_t)refIdx])) {
                allRecords = mainStorage.readAll();
                appendHistoryLog(currentUser, "ACCEPT_REFERENCE", QString::fromStdString(reference[(size_t)refIdx].getName()) + " v" +
                    QString::fromStdString(reference[(size_t)refIdx].getVersion()));
                rebuild();
                QMessageBox::information(&dlg, "Готово", "Запись обновлена значением из эталона.");
            }
        } catch (const exception& err) {
            QMessageBox::warning(&dlg, "Ошибка", QString::fromStdString(err.what()));
        }
    });
    QObject::connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    appendHistoryLog(currentUser, "VERIFY", QString::fromStdString(refPath.toStdString()) + " (mismatches=" + QString::number((int)report.mismatches.size()) + ")");
    dlg.exec();
}

static QString translateAction(const QString& code) {
    if (code == "ADD") return "Добавление";
    if (code == "EDIT") return "Изменение";
    if (code == "DELETE") return "Удаление";
    if (code == "IMPORT_CSV") return "Импорт CSV";
    if (code == "IMPORT_JSON") return "Импорт JSON";
    if (code == "IMPORT_FOLDER") return "Импорт папки";
    if (code == "EXPORT_CSV") return "Экспорт CSV";
    if (code == "EXPORT_JSON") return "Экспорт JSON";
    if (code == "EXPORT_FILTERED_BIN") return "Формирование 2-го файла";
    if (code == "EXPORT_FILTERED_CSV") return "Экспорт 2-го файла в CSV";
    if (code == "VERIFY") return "Сверка с эталоном";
    if (code == "ACCEPT_REFERENCE") return "Принят эталон";
    return code;
}

void MainWindow::onShowHistory() {
    QDialog dlg(this);
    dlg.setWindowTitle("Журнал действий");
    dlg.resize(760, 480);
    QVBoxLayout* layout = new QVBoxLayout(&dlg);

    QTableWidget* table = new QTableWidget(&dlg);
    table->setColumnCount(4);
    table->setHorizontalHeaderLabels({"Дата", "Пользователь", "Действие", "Детали"});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);

    ifstream in("data/history.log");
    string line;
    int row = 0;
    while (getline(in, line)) {
        QString qline = QString::fromStdString(line);
        QStringList parts = qline.split(" | ");
        if (parts.size() < 4) continue;

        QString action = translateAction(parts[2].trimmed());
        QString details = parts[3].trimmed();

        if (details.contains('/') && !details.contains(' ')) {
            details = QFileInfo(details).fileName();
        }
        table->insertRow(row);
        table->setItem(row, 0, new QTableWidgetItem(parts[0]));
        table->setItem(row, 1, new QTableWidgetItem(parts[1]));
        table->setItem(row, 2, new QTableWidgetItem(action));
        table->setItem(row, 3, new QTableWidgetItem(details));
        row++;
    }
    if (row == 0) {
        table->setRowCount(1);
        table->setItem(0, 0, new QTableWidgetItem("Журнал пуст"));
        table->setSpan(0, 0, 1, 4);
    }
    layout->addWidget(table);

    QPushButton* closeBtn = new QPushButton("Закрыть", &dlg);
    layout->addWidget(closeBtn);
    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
    dlg.exec();
}