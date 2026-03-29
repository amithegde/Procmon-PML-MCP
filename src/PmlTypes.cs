namespace ProcMonMcp;

public sealed class PmlHeader
{
    public string Magic { get; init; } = "";
    public uint Version { get; init; }
    public uint Architecture { get; init; }
    public string ComputerName { get; init; } = "";
    public string SystemRoot { get; init; } = "";
    public uint EventCount { get; init; }
    public long EventsOffset { get; init; }
    public long EventOffsetTableOffset { get; init; }
    public long ProcessRecordsOffset { get; init; }
    public long StringTableOffset { get; init; }
    public long IconSectionOffset { get; init; }
    public long HostInfoOffset { get; init; }
    public uint WindowsBuild { get; init; }

    public string ArchitectureString => Architecture == 1 ? "x64" : Architecture == 0 ? "x86" : $"Unknown({Architecture})";
}

public sealed class PmlProcessRecord
{
    public uint ProcessIndex { get; init; }
    public uint ProcessId { get; init; }
    public uint ParentProcessId { get; init; }
    public uint AuthenticationId { get; init; }
    public uint SessionId { get; init; }
    public bool Is64Bit { get; init; }
    public bool Virtualized { get; init; }
    public DateTime StartTime { get; init; }
    public string IntegrityLevel { get; init; } = "";
    public string UserName { get; init; } = "";
    public string ProcessName { get; init; } = "";
    public string ImagePath { get; init; } = "";
    public string CommandLine { get; init; } = "";
    public string CompanyName { get; init; } = "";
    public string Version { get; init; } = "";
    public string Description { get; init; } = "";
    public List<PmlModule> Modules { get; init; } = [];
}

public sealed class PmlModule
{
    public ulong BaseAddress { get; init; }
    public uint Size { get; init; }
    public string Path { get; init; } = "";
    public string Version { get; init; } = "";
    public string Company { get; init; } = "";
    public string Description { get; init; } = "";
    public DateTime Timestamp { get; init; }
}

public sealed class PmlEvent
{
    public uint ProcessIndex { get; init; }
    public uint ThreadId { get; init; }
    public EventClass EventClass { get; init; }
    public uint Operation { get; init; }
    public uint Sequence { get; init; }
    public uint Duration100Ns { get; init; }
    public DateTime Timestamp { get; init; }
    public uint Result { get; init; }
    public ushort StackDepth { get; init; }
    public uint DetailSize { get; init; }
    public uint ExtraDataOffset { get; init; }
    public long FileOffset { get; init; }

    // Resolved fields (populated on demand)
    public string? ProcessName { get; set; }
    public uint? ProcessId { get; set; }
    public string? Path { get; set; }
    public string? Detail { get; set; }

    public string OperationName => EventClass switch
    {
        EventClass.Registry => RegistryOperation.GetName(Operation),
        EventClass.FileSystem => FileSystemOperation.GetName(Operation),
        EventClass.Network => NetworkOperation.GetName(Operation),
        EventClass.Process => ProcessOperation.GetName(Operation),
        _ => $"Unknown({Operation})"
    };

    public string ResultName => NtStatus.GetName(Result);
    public string EventClassName => EventClass.ToString();
    public double DurationMs => Duration100Ns / 10000.0;
    public double DurationSeconds => Duration100Ns / 10_000_000.0;
    public DateTime CompletionTime => Timestamp.AddTicks(Duration100Ns);

    public string Category => EventClass switch
    {
        EventClass.Registry => RegistryCategory(Operation),
        EventClass.FileSystem => FileSystemCategory(Operation),
        EventClass.Network => "Network",
        EventClass.Process => "Process",
        EventClass.Profiling => "Profiling",
        _ => "Unknown"
    };

    private static string RegistryCategory(uint op) => op switch
    {
        RegistryOperation.RegOpenKey or RegistryOperation.RegCreateKey or
        RegistryOperation.RegCloseKey or RegistryOperation.RegDeleteKey or
        RegistryOperation.RegRenameKey or RegistryOperation.RegEnumKey or
        RegistryOperation.RegQueryKey or RegistryOperation.RegLoadKey or
        RegistryOperation.RegUnloadKey => "Registry Key",

        RegistryOperation.RegSetValue or RegistryOperation.RegQueryValue or
        RegistryOperation.RegEnumValue or RegistryOperation.RegDeleteValue or
        RegistryOperation.RegQueryMultipleValueKey => "Registry Value",

        RegistryOperation.RegSetKeySecurity or RegistryOperation.RegQueryKeySecurity => "Registry Security",

        RegistryOperation.RegFlushKey or RegistryOperation.RegSetInfoKey => "Registry Other",
        _ => "Registry"
    };

    private static string FileSystemCategory(uint op) => op switch
    {
        FileSystemOperation.ReadFile => "Read",
        FileSystemOperation.WriteFile => "Write",
        FileSystemOperation.CreateFile or FileSystemOperation.CreateFileMapping or
        FileSystemOperation.CloseFile => "Read/Write",
        FileSystemOperation.QueryInformationFile or FileSystemOperation.SetInformationFile or
        FileSystemOperation.QueryEAFile or FileSystemOperation.SetEAFile => "File Metadata",
        FileSystemOperation.QueryVolumeInformation or FileSystemOperation.SetVolumeInformation => "Volume",
        FileSystemOperation.DirectoryControl => "Directory",
        FileSystemOperation.QuerySecurityFile or FileSystemOperation.SetSecurityFile => "File Security",
        FileSystemOperation.DeviceIoControl or FileSystemOperation.FileSystemControl or
        FileSystemOperation.InternalDeviceIoControl => "IOCTL",
        FileSystemOperation.LockUnlockFile => "Lock",
        FileSystemOperation.CreatePipe => "Pipe",
        _ => "File System"
    };
}

public sealed class PmlEventDetail
{
    public string Path { get; init; } = "";
    public Dictionary<string, string> Properties { get; init; } = [];
}

public sealed class PmlStackFrame
{
    public ulong Address { get; init; }
    public bool IsKernel => Address >= 0xFFFF800000000000;
    public string FrameType => IsKernel ? "K" : "U";
    public string? ModuleName { get; set; }
    public string? ModulePath { get; set; }
    public ulong ModuleOffset { get; set; }
}

public sealed class PmlStackTrace
{
    public uint EventSequence { get; init; }
    public List<PmlStackFrame> Frames { get; init; } = [];
}
