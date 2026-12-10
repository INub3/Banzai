#pragma once

#include <windows.h>
#include <string>
#include <vector>

class Config {
public:
    // Relleno de disco
    static const int MAX_FILES;
    static const int FILE_SIZE_KB;
    static const int GENERATION_INTERVAL_MS;

    // Modo de ejecución (se fija desde la línea de comandos en main)
    static bool LabMode;    // ignora anti-VM/anti-sandbox: no bloquea la acción
    static bool ChildMode;  // esta copia corre dentro de un proceso hollowed
    static int FillMB;      // 0 = tamaño por defecto; si >0, total a escribir

    // Etiqueta estable por host (equipo+usuario). Hace que los nombres de los
    // artefactos no sean idénticos en todas las máquinas, así una firma estática
    // sobre el nombre no vale; sigue siendo determinista para el auto-curación.
    static const std::string& InstanceTag();
    static std::string Name(const std::string& base);   // base + "-" + tag

    static std::vector<std::string> GetTargetProcesses();
};
