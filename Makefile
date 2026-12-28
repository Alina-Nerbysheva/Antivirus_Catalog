CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -g -Isources -Isources/core -Isources/ui -Isources/json

QT_MODULES := Widgets Network
QT_PKG := $(shell pkg-config --exists Qt6Widgets && echo Qt6Widgets || echo Qt5Widgets)
QT_VER := $(shell pkg-config --exists Qt6Widgets && echo Qt6 || echo Qt5)

QT_CFLAGS := $(shell pkg-config --cflags $(foreach m,$(QT_MODULES),$(QT_VER)$(m)))
QT_LIBS   := $(shell pkg-config --libs   $(foreach m,$(QT_MODULES),$(QT_VER)$(m)))

MOC := $(shell pkg-config --variable=libexecdir $(QT_PKG) 2>/dev/null)/moc
ifeq ($(wildcard $(MOC)),)
	MOC := $(firstword $(wildcard /usr/lib/qt6/libexec/moc /usr/lib/x86_64-linux-gnu/qt6/libexec/moc /usr/lib/qt5/bin/moc) $(shell command -v moc6 moc5 moc 2>/dev/null))
endif

CXXFLAGS += $(QT_CFLAGS)

TARGET = AntivirusCatalog
OBJ_DIR = build_make

SRCS = \
	sources/main.cpp \
	sources/core/Record.cpp \
	sources/core/AuthManager.cpp \
	sources/core/BinaryStorage.cpp \
	sources/core/CatalogService.cpp \
	sources/core/JsonSerializer.cpp \
	sources/ui/LoginDialog.cpp \
	sources/ui/RecordDialog.cpp \
	sources/ui/MainWindow.cpp 

MOC_HEADERS = \
	sources/ui/LoginDialog.h \
	sources/ui/RecordDialog.h \
	sources/ui/MainWindow.h 

OBJS = $(patsubst %.cpp,$(OBJ_DIR)/%.o,$(SRCS))
MOC_SRCS = $(patsubst sources/%.h,$(OBJ_DIR)/moc_%.cpp,$(MOC_HEADERS))
MOC_OBJS = $(patsubst %.cpp,%.o,$(MOC_SRCS))

all: $(TARGET)

$(TARGET): $(OBJS) $(MOC_OBJS)
	$(CXX) $^ -o $@ $(QT_LIBS)

$(OBJ_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJ_DIR)/moc_%.cpp: sources/%.h
	@mkdir -p $(dir $@)
	$(MOC) $(QT_CFLAGS) $< -o $@

run: $(TARGET)
	./$(TARGET)

clean:
	rm -rf $(OBJ_DIR) $(TARGET)

.PHONY: all run clean