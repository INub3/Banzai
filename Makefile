CXX = g++

CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -static -static-libgcc -static-libstdc++ -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN -Wno-cast-function-type
# -Wno-cast-function-type: el proyecto resuelve APIs con GetProcAddress a proposito,
# asi que el cast FARPROC -> puntero tipado es inevitable y no es un bug.
# Subsistema GUI: imprescindible para que el payload pueda inyectarse en
# procesos GUI (svchost, dllhost, rundll32...). Se mantiene "main" como punto
# de entrada, por eso no se usa -mwindows.
GUI_LDFLAGS = -Wl,-subsystem,windows -Wl,-e,mainCRTStartup
LDFLAGS = $(GUI_LDFLAGS) -static-libgcc -static-libstdc++ -ladvapi32 -luser32 -lshell32 -lpsapi -lole32 -liphlpapi

# Directorios
SRCDIR = src
INCDIR = include
OBJDIR = obj
BINDIR = bin

# Archivos fuente específicos
SOURCES = $(SRCDIR)/main.cpp \
          $(SRCDIR)/Config.cpp \
          $(SRCDIR)/ProcessHollower.cpp \
          $(SRCDIR)/PersistenceManager.cpp \
          $(SRCDIR)/DiskFiller.cpp \
          $(SRCDIR)/SystemMonitor.cpp \
          $(SRCDIR)/EvasionEngine.cpp

OBJECTS = $(OBJDIR)/main.o \
          $(OBJDIR)/Config.o \
          $(OBJDIR)/ProcessHollower.o \
          $(OBJDIR)/PersistenceManager.o \
          $(OBJDIR)/DiskFiller.o \
          $(OBJDIR)/SystemMonitor.o \
          $(OBJDIR)/EvasionEngine.o

# Target
TARGET = $(BINDIR)/SystemMonitor.exe

# Reglas principales
all: directories $(TARGET)

directories:
	@if not exist $(OBJDIR) mkdir $(OBJDIR)
	@if not exist $(BINDIR) mkdir $(BINDIR)

$(TARGET): $(OBJECTS)
	$(CXX) $(OBJECTS) -o $@ $(LDFLAGS)
	@echo [✓] Compiled: $(TARGET)

# Reglas de compilación
$(OBJDIR)/main.o: $(SRCDIR)/main.cpp $(wildcard $(INCDIR)/*.h)
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/Config.o: $(SRCDIR)/Config.cpp $(INCDIR)/Config.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/ProcessHollower.o: $(SRCDIR)/ProcessHollower.cpp $(INCDIR)/ProcessHollower.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/PersistenceManager.o: $(SRCDIR)/PersistenceManager.cpp $(INCDIR)/PersistenceManager.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/DiskFiller.o: $(SRCDIR)/DiskFiller.cpp $(INCDIR)/DiskFiller.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/SystemMonitor.o: $(SRCDIR)/SystemMonitor.cpp $(INCDIR)/SystemMonitor.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

$(OBJDIR)/EvasionEngine.o: $(SRCDIR)/EvasionEngine.cpp $(INCDIR)/EvasionEngine.h
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

clean:
	@if exist $(OBJDIR) rmdir /s /q $(OBJDIR)
	@if exist $(BINDIR) rmdir /s /q $(BINDIR)
	@echo [✓] Clean completed

help:
	@echo === Build System ===
	@echo Commands:
	@echo   make all    - Build project
	@echo   make clean  - Clean build files
	@echo   make help   - Show this help
	@echo.
	@echo Compiler: $(CXX)
	@echo Flags: $(CXXFLAGS)

.PHONY: all clean directories help