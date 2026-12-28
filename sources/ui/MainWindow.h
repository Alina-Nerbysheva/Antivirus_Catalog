#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include "AuthManager.h"
#include "BinaryStorage.h"
#include "CatalogService.h"
#include "Record.h"
#include "RecordDialog.h"

#include <QMainWindow>
#include <QString>
#include <vector>

class QComboBox;
class QLabel;
class QLineEdit;
class QTableWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    MainWindow(BinaryStorage& mainFile, BinaryStorage& filteredFile, AuthManager& authManager, const QString& userName, int role = READER, QWidget* parent = nullptr);

private slots:
    void onAdd();
    void onEdit();
    void onDelete();
    void onSearch();
    void onFilter();
    void onApplySort();
    void onResetSort();
    void onCellClicked(int row, int column);
    void onCheckActualDates();
    void onExportSecondFile();
    void onExportSecondFileCsv();
    void onViewSecondFile();
    void onShowStats();
    void onRegisterUser();
    void onChangePassword();
    void onExportCsv();
    void onImportCsv();
    void onCompare();
    void onExportJson();
    void onImportJson();
    void onImportFolder();
    void onVerifyAgainstReference();
    void onShowHistory();

private:
    void setupUi();
    void reloadTable();
    void fillTable(const vector<AntivirusRecord>& list);
    int getSelectedIndex() const;
    QString buildShortDescription(const AntivirusRecord& rec) const;

    int role;
    bool isAdmin() const { return role == ADMIN; }

    BinaryStorage& mainStorage;
    BinaryStorage& filteredStorage;
    AuthManager& auth;
    QString currentUser;
    int maxAgeDays;

    vector<AntivirusRecord> allRecords;
    vector<AntivirusRecord> displayedRecords;

    QComboBox* sortFieldCombo;
    QComboBox* sortOrderCombo;
    QTableWidget* table;
    QLineEdit* searchEdit;
    QLabel* statusLabel;
    QStringList mismatchKeys; 
};

#endif