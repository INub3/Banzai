#pragma once

#include <windows.h>
#include <string>
#include <atomic>
// ...existing code...

class DiskFiller {
private:
    std::string baseDirectory;
    std::atomic<bool> running;
    std::atomic<int> fileCount;
    HANDLE workerThread;
    
    // Configuración
    int maxFiles;
    int fileSizeKB;
    int generationInterval;
    
    // Métodos internos
    bool CreateHiddenDirectory();
    std::string GenerateRandomFilename() const;
    bool GenerateFile(const std::string& filepath);
    
    // Detección de espacio
public:
    ULONGLONG GetFreeDiskSpace(const std::string& drive = "C:") const;
private:
    bool IsDiskSpaceLow() const;
    
public:
    DiskFiller();
    explicit DiskFiller(const std::string& dir);
    ~DiskFiller();
    
    // Control principal
    bool Start();
    bool Stop();
    bool Pause(int milliseconds = 0);
    
    // Configuración
    void SetMaxFiles(int max);
    void SetFileSizeKB(int size);
    void SetGenerationInterval(int interval);

    // Estado
    bool IsRunning() const;
    int GetFileCount() const;

    // Utilitarios
    static bool HideFile(const std::string& filepath);
    
    // Métodos internos (públicos para acceso desde funciones de thread)
    void WorkerFunction();
    
private:
    void Cleanup();
};