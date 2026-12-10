# Banzai / SystemMonitor — binario de prueba de EDR

Simulador de adversario para laboratorio. Sirve para medir **detección y respuesta** de un EDR
(CrowdStrike y otros) sobre persistencia, inyección de procesos y evasión.

> Solo para VMs de laboratorio con autorización por escrito. No usar en producción.

---

## Requisitos

- Windows 10/11 x64
- MinGW-w64 (`g++` 13 o superior) y `mingw32-make`
- **Administrador** para las rutas de HKLM, servicio y Active Setup

## Compilar

```bat
cd Banzai
mingw32-make          :: genera bin\SystemMonitor.exe
mingw32-make clean    :: borra obj\ y bin\
```

El binario se enlaza como **GUI** a propósito: un payload de consola no puede inyectarse en
procesos GUI (el hijo muere con `0xC0000142`). Por eso `main` sigue siendo el punto de entrada
pero el subsistema es Windows GUI.

## Uso

```bat
SystemMonitor.exe [--lab] [--console] [--fill-mb N]
```

| Flag | Para qué |
|---|---|
| `--lab` | Ignora las heurísticas de anti-VM/anti-sandbox. **Obligatorio en VMs**: si no, el bit de hypervisor de CPUID hace que no llegue a inyectar. |
| `--console` | Abre una consola y redirige los logs. El binario es GUI, así que sin esto no se ve nada. |
| `--fill-mb N` | Relleno de disco en MB (0–1024). `0` = comportamiento por defecto (~10 MB). |
| `--hollowed` | Uso interno: se lo pasa el inyector a la copia que corre dentro del proceso anfitrión, para que no vuelva a persistir ni a inyectar. |

Si el binario lo arranca el Administrador de servicios, entra en modo servicio automáticamente
(`ServiceMain`), sin necesidad de flags.

## Qué hace

1. **Persistencia**: registro (`Run`/`RunOnce`), tarea programada oculta, carpeta de Inicio,
   Active Setup, servicio con reinicio automático y copias de respaldo.
2. **Inyección**: *process hollowing* sobre `svchost`, `dllhost`, `rundll32`, `taskhostw` o `cmd`.
3. **Evasión**: API hashing por PEB, anti-VM (CPUID), anti-debug, *sleep* ofuscado.
4. **Impacto**: relleno de disco con archivos ocultos.
5. **Auto-curación**: cada 30 s comprueba sus artefactos y repone lo que falte.

## Artefactos que deja

Los nombres llevan un sufijo `<tag>` estable por equipo (`hash(equipo+usuario)`), así que
**no son iguales en todas las máquinas**.

| Artefacto | Ruta / nombre |
|---|---|
| Registro | `HKCU\...\CurrentVersion\Run` y `RunOnce` → `AppSync-<tag>` |
| Tarea | `AppSync-<tag>` (oculta, diaria) |
| Inicio | `%APPDATA%\...\Startup\AppSync-<tag>.lnk` |
| Copias | `%LOCALAPPDATA%\Microsoft\DeviceSync\sync-<tag>.dat` (+ `Roaming`, + `ProgramData` si hay admin) |
| Relleno | `%TEMP%\Cache-<tag>\cache_*.dat` |
| Servicio | `AppSyncSvc-<tag>` (solo admin) |
| Active Setup | `HKLM\...\Installed Components\{AppSync-<tag>}` (solo admin) |

## Limpiar

```bat
schtasks /delete /tn AppSync-<tag> /f
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AppSync-<tag> /f
sc delete AppSyncSvc-<tag>
```

Lo más práctico en laboratorio es **revertir el snapshot** de la VM.

## Limitaciones conocidas

- Servicio, Active Setup y las claves HKLM requieren elevación; sin admin se omiten en silencio.
- En algunos equipos Windows rechaza *cualquier* tarea con trigger de inicio de sesión; el código
  reintenta solo con el trigger de calendario.
- `notepad.exe` no sirve como anfitrión (falla con `0xC0000135`).
- No tiene C2: no genera tráfico de red. La detección tiene que venir por proceso, registro,
  tarea, servicio y ficheros.
