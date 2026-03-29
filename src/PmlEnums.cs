namespace ProcMonMcp;

public enum EventClass : uint
{
    Process = 0,
    FileSystem = 1,
    Registry = 2,
    Network = 3,
    Profiling = 4
}

public static class RegistryOperation
{
    public const uint RegOpenKey = 0;
    public const uint RegCreateKey = 1;
    public const uint RegCloseKey = 2;
    public const uint RegQueryKey = 3;
    public const uint RegSetValue = 4;
    public const uint RegQueryValue = 5;
    public const uint RegEnumValue = 6;
    public const uint RegEnumKey = 7;
    public const uint RegDeleteKey = 8;
    public const uint RegDeleteValue = 9;
    public const uint RegFlushKey = 10;
    public const uint RegLoadKey = 11;
    public const uint RegUnloadKey = 12;
    public const uint RegRenameKey = 13;
    public const uint RegSetInfoKey = 14;
    public const uint RegQueryMultipleValueKey = 15;
    public const uint RegSetKeySecurity = 16;
    public const uint RegQueryKeySecurity = 17;

    public static string GetName(uint op) => op switch
    {
        RegOpenKey => "RegOpenKey",
        RegCreateKey => "RegCreateKey",
        RegCloseKey => "RegCloseKey",
        RegQueryKey => "RegQueryKey",
        RegSetValue => "RegSetValue",
        RegQueryValue => "RegQueryValue",
        RegEnumValue => "RegEnumValue",
        RegEnumKey => "RegEnumKey",
        RegDeleteKey => "RegDeleteKey",
        RegDeleteValue => "RegDeleteValue",
        RegFlushKey => "RegFlushKey",
        RegLoadKey => "RegLoadKey",
        RegUnloadKey => "RegUnloadKey",
        RegRenameKey => "RegRenameKey",
        RegSetInfoKey => "RegSetInfoKey",
        RegQueryMultipleValueKey => "RegQueryMultipleValueKey",
        RegSetKeySecurity => "RegSetKeySecurity",
        RegQueryKeySecurity => "RegQueryKeySecurity",
        _ => $"RegUnknown({op})"
    };
}

public static class FileSystemOperation
{
    public const uint VolumeDismount = 0;
    public const uint VolumeMount = 1;
    public const uint CreateFile = 2;
    public const uint CreateFileMapping = 3;
    public const uint CloseFile = 4;
    public const uint ReadFile = 5;
    public const uint WriteFile = 6;
    public const uint QueryInformationFile = 7;
    public const uint SetInformationFile = 8;
    public const uint QueryEAFile = 9;
    public const uint SetEAFile = 10;
    public const uint FlushBuffersFile = 11;
    public const uint QueryVolumeInformation = 12;
    public const uint SetVolumeInformation = 13;
    public const uint DirectoryControl = 14;
    public const uint FileSystemControl = 15;
    public const uint DeviceIoControl = 16;
    public const uint InternalDeviceIoControl = 17;
    public const uint Shutdown = 18;
    public const uint LockUnlockFile = 19;
    public const uint CreatePipe = 20;
    public const uint QuerySecurityFile = 21;
    public const uint SetSecurityFile = 22;
    public const uint Power = 23;
    public const uint SystemControl = 24;
    public const uint DeviceChange = 25;
    public const uint QueryFileQuota = 26;
    public const uint SetFileQuota = 27;
    public const uint PlugAndPlay = 28;

    public static string GetName(uint op) => op switch
    {
        VolumeDismount => "VolumeDismount",
        VolumeMount => "VolumeMount",
        CreateFile => "CreateFile",
        CreateFileMapping => "CreateFileMapping",
        CloseFile => "CloseFile",
        ReadFile => "ReadFile",
        WriteFile => "WriteFile",
        QueryInformationFile => "QueryInformationFile",
        SetInformationFile => "SetInformationFile",
        QueryEAFile => "QueryEAFile",
        SetEAFile => "SetEAFile",
        FlushBuffersFile => "FlushBuffersFile",
        QueryVolumeInformation => "QueryVolumeInformation",
        SetVolumeInformation => "SetVolumeInformation",
        DirectoryControl => "DirectoryControl",
        FileSystemControl => "FileSystemControl",
        DeviceIoControl => "DeviceIoControl",
        InternalDeviceIoControl => "InternalDeviceIoControl",
        Shutdown => "Shutdown",
        LockUnlockFile => "LockUnlockFile",
        CreatePipe => "CreatePipe",
        QuerySecurityFile => "QuerySecurityFile",
        SetSecurityFile => "SetSecurityFile",
        Power => "Power",
        SystemControl => "SystemControl",
        DeviceChange => "DeviceChange",
        QueryFileQuota => "QueryFileQuota",
        SetFileQuota => "SetFileQuota",
        PlugAndPlay => "PlugAndPlay",
        _ => $"FsUnknown({op})"
    };
}

public static class NetworkOperation
{
    public const uint Unknown = 0;
    public const uint Send = 1;
    public const uint Receive = 2;
    public const uint Accept = 3;
    public const uint Connect = 4;
    public const uint Disconnect = 5;
    public const uint Reconnect = 6;
    public const uint Retransmit = 7;
    public const uint TCPCopy = 8;
    public const uint UDPBroadcast = 9;

    public static string GetName(uint op) => op switch
    {
        Unknown => "NetUnknown",
        Send => "Send",
        Receive => "Receive",
        Accept => "Accept",
        Connect => "Connect",
        Disconnect => "Disconnect",
        Reconnect => "Reconnect",
        Retransmit => "Retransmit",
        TCPCopy => "TCPCopy",
        UDPBroadcast => "UDPBroadcast",
        _ => $"NetOp({op})"
    };
}

public static class ProcessOperation
{
    public const uint ProcessDefined = 0;
    public const uint ProcessCreate = 1;
    public const uint ProcessExit = 2;
    public const uint ThreadCreate = 3;
    public const uint ThreadExit = 4;
    public const uint LoadImage = 5;

    public static string GetName(uint op) => op switch
    {
        ProcessDefined => "Process Defined",
        ProcessCreate => "Process Create",
        ProcessExit => "Process Exit",
        ThreadCreate => "Thread Create",
        ThreadExit => "Thread Exit",
        LoadImage => "Load Image",
        _ => $"ProcessOp({op})"
    };
}

public static class NtStatus
{
    public static string GetName(uint status) => status switch
    {
        0x00000000 => "SUCCESS",
        0x00000103 => "PENDING",
        0x00000104 => "REPARSE",
        0x00000105 => "MORE_ENTRIES",
        0x00000106 => "NOT_ALL_ASSIGNED",
        0x00000107 => "SOME_NOT_MAPPED",
        0x00000108 => "OPLOCK_BREAK_IN_PROGRESS",
        0x0000010C => "NOTIFY_ENUM_DIR",
        0x00000110 => "FILE_LOCKED_WITH_ONLY_READERS",
        0x00000111 => "FILE_LOCKED_WITH_WRITERS",
        0x80000005 => "BUFFER_OVERFLOW",
        0x80000006 => "NO_MORE_FILES",
        0x8000001A => "NO_MORE_ENTRIES",
        0xC0000002 => "NOT_IMPLEMENTED",
        0xC0000005 => "ACCESS_VIOLATION",
        0xC0000008 => "INVALID_HANDLE",
        0xC000000D => "INVALID_PARAMETER",
        0xC000000F => "NO_SUCH_FILE",
        0xC0000010 => "INVALID_DEVICE_REQUEST",
        0xC0000011 => "END_OF_FILE",
        0xC0000022 => "ACCESS_DENIED",
        0xC0000033 => "OBJECT_NAME_INVALID",
        0xC0000034 => "NAME_NOT_FOUND",
        0xC0000035 => "OBJECT_NAME_COLLISION",
        0xC000003A => "PATH_NOT_FOUND",
        0xC0000043 => "SHARING_VIOLATION",
        0xC000004F => "EAS_NOT_SUPPORTED",
        0xC0000056 => "DELETE_PENDING",
        0xC000007C => "NO_SUCH_PRIVILEGE",
        0xC0000098 => "FILE_IS_A_DIRECTORY",
        0xC00000BA => "NOT_A_DIRECTORY",
        0xC00000BB => "NOT_SAME_DEVICE",
        0xC00000D5 => "DUPLICATE_NAME",
        0xC0000101 => "DIRECTORY_NOT_EMPTY",
        0xC000010D => "CANNOT_DELETE",
        0xC0000120 => "CANCELLED",
        0xC0000121 => "CANNOT_DELETE",
        0xC0000128 => "FILE_CLOSED",
        0xC0000135 => "DLL_NOT_FOUND",
        0xC000013E => "PIPE_BROKEN",
        0xC0000185 => "IO_DEVICE_ERROR",
        0xC0000225 => "NOT_FOUND",
        0xC0000241 => "INVALID_INFO_CLASS",
        _ => $"0x{status:X8}"
    };
}
