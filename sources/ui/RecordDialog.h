#ifndef RECORDDIALOG_H
#define RECORDDIALOG_H

#include <QDialog>
#include <QString>

class QComboBox;
class QDoubleSpinBox;
class QLineEdit;
class QSpinBox;

struct AntivirusUiItem {
    QString name;
    QString vendor;
    QString version;
    QString updateDate;
    int licenseCode;
    int releaseYear;
    double scoreProtection;
    double scorePerformance;
    double scoreFeatures;
    double scoreFalsePos;
};

class RecordDialog : public QDialog {
    Q_OBJECT

public:
    explicit RecordDialog(QWidget* parent = nullptr);

    void setItem(const AntivirusUiItem& item);
    AntivirusUiItem getItem() const;

private slots:
    void onSave();

private:
    QLineEdit* nameEdit;
    QLineEdit* vendorEdit;
    QLineEdit* versionEdit;
    QLineEdit* updateDateEdit;
    QComboBox* licenseCombo;
    QSpinBox* yearSpin;
    QDoubleSpinBox* protectionSpin;
    QDoubleSpinBox* performanceSpin;
    QDoubleSpinBox* featuresSpin;
    QDoubleSpinBox* falsePosSpin;
};

#endif