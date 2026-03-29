using System.Text;

namespace ProcMonMcp;

/// <summary>
/// Reads and parses Process Monitor .PML log files.
/// Thread-safe for concurrent reads after initialization.
/// </summary>
public sealed class PmlReader : IDisposable
{
    // PML format constants
    private const string PmlMagic = "PML_";
    private const uint SupportedVersion = 9;
    private const int HeaderEventCountOffset = 0x234;
    private const int HeaderOffsetsStart = 0x240;
    private const int HeaderWindowsBuildOffset = 0x27C;
    private const int HeaderHostInfoOffset = 0x3A0;
    private const int EventHeaderSize = 52;
    private const int EventOffsetEntrySize = 5; // 4-byte offset + 1 flag byte
    private const int ProcessRecordHeaderSize = 108;
    private const int ModuleRecordSize = 64;
    private const int MaxStringTableEntries = 10_000_000;
    private const int MaxStringByteLength = 1_000_000;
    private const ulong KernelAddressThreshold = 0xFFFF800000000000;

    private readonly BinaryReader _reader;
    private readonly object _lock = new();
    private PmlHeader? _header;
    private string[]? _stringTable;
    private long[]? _eventOffsets;
    private PmlProcessRecord[]? _processes;
    private Dictionary<uint, PmlProcessRecord>? _processIndex;
    private Dictionary<uint, PmlProcessRecord>? _pidIndex;
    private DateTime _firstEventTime;

    public PmlReader(string filePath)
    {
        var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        _reader = new BinaryReader(stream, Encoding.Unicode);
    }

    internal PmlReader(Stream stream)
    {
        _reader = new BinaryReader(stream, Encoding.Unicode, leaveOpen: true);
    }

    public PmlHeader Header => _header ?? throw new InvalidOperationException("Call Initialize() first");

    public void Initialize()
    {
        _header = ReadHeader();
        _stringTable = ReadStringTable();
        _eventOffsets = ReadEventOffsets();
        _processes = ReadProcessRecords();
        _processIndex = _processes.ToDictionary(p => p.ProcessIndex);
        _pidIndex = _processes.GroupBy(p => p.ProcessId).ToDictionary(g => g.Key, g => g.First());

        // Cache first event time for relative time calculations
        if (_header.EventCount > 0)
        {
            var first = ReadEvent(0);
            _firstEventTime = first.Timestamp;
        }
    }

    public int EventCount => (int)Header.EventCount;
    public IReadOnlyList<PmlProcessRecord> Processes => _processes ?? throw new InvalidOperationException("Call Initialize() first");
    public DateTime FirstEventTime => _firstEventTime;

    private void EnsureInitialized()
    {
        if (_header == null || _eventOffsets == null || _processes == null || _processIndex == null || _stringTable == null)
            throw new InvalidOperationException("Call Initialize() first");
    }

    public PmlProcessRecord? GetProcessByIndex(uint processIndex)
    {
        EnsureInitialized();
        _processIndex!.TryGetValue(processIndex, out var proc);
        return proc;
    }

    public PmlProcessRecord? GetProcessByPid(uint pid)
    {
        EnsureInitialized();
        _pidIndex!.TryGetValue(pid, out var proc);
        return proc;
    }

    public PmlEvent ReadEvent(int index)
    {
        EnsureInitialized();
        if (index < 0 || index >= EventCount)
            throw new ArgumentOutOfRangeException(nameof(index));

        lock (_lock)
        {
            long offset = _eventOffsets![index];
            _reader.BaseStream.Seek(offset, SeekOrigin.Begin);
            return ReadEventAt(offset);
        }
    }

    public PmlEvent ReadEventBySequence(uint sequence)
    {
        EnsureInitialized();
        // Fast path: sequence numbers are typically 1-based and match index+1
        int index = (int)(sequence - 1);
        if (index >= 0 && index < EventCount)
        {
            var evt = ReadEvent(index);
            if (evt.Sequence == sequence) return evt;
        }
        // Sequences are monotonically increasing, so use binary search
        int lo = 0, hi = EventCount - 1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            var evt = ReadEvent(mid);
            if (evt.Sequence == sequence) return evt;
            if (evt.Sequence < sequence) lo = mid + 1;
            else hi = mid - 1;
        }
        throw new KeyNotFoundException($"Event with sequence {sequence} not found");
    }

    public PmlStackTrace ReadStackTrace(int eventIndex)
    {
        EnsureInitialized();
        if (eventIndex < 0 || eventIndex >= EventCount)
            throw new ArgumentOutOfRangeException(nameof(eventIndex));

        lock (_lock)
        {
            long offset = _eventOffsets![eventIndex];
            _reader.BaseStream.Seek(offset, SeekOrigin.Begin);

            var processIdx = _reader.ReadUInt32();
            _ = _reader.ReadUInt32(); // tid
            _ = _reader.ReadUInt32(); // class
            _ = _reader.ReadUInt32(); // op
            var seq = _reader.ReadUInt32();
            _ = _reader.ReadBytes(8); // ctx + duration
            _ = _reader.ReadBytes(8); // timestamp
            _ = _reader.ReadUInt32(); // result
            var stackDepth = _reader.ReadUInt16();
            _ = _reader.ReadBytes(2); // padding
            _ = _reader.ReadUInt32(); // detail size
            _ = _reader.ReadUInt32(); // extra offset

            var frames = new List<PmlStackFrame>(stackDepth);
            for (int i = 0; i < stackDepth; i++)
            {
                var addr = _reader.ReadUInt64();
                var frame = new PmlStackFrame { Address = addr };
                ResolveStackFrame(frame, processIdx);
                frames.Add(frame);
            }

            return new PmlStackTrace { EventSequence = seq, Frames = frames };
        }
    }

    /// <summary>
    /// Read detailed event information including path and parsed detail properties.
    /// </summary>
    public PmlEventDetail ReadEventDetail(int eventIndex)
    {
        EnsureInitialized();
        if (eventIndex < 0 || eventIndex >= EventCount)
            throw new ArgumentOutOfRangeException(nameof(eventIndex));

        lock (_lock)
        {
            long offset = _eventOffsets![eventIndex];
            _reader.BaseStream.Seek(offset, SeekOrigin.Begin);

            var processIdx = _reader.ReadUInt32();
            _ = _reader.ReadUInt32(); // tid
            var eventClass = (EventClass)_reader.ReadUInt32();
            var operation = _reader.ReadUInt32();
            _ = _reader.ReadBytes(8); // seq + ctx
            _ = _reader.ReadBytes(4); // duration
            _ = _reader.ReadBytes(8); // timestamp
            _ = _reader.ReadUInt32(); // result
            var stackDepth = _reader.ReadUInt16();
            _ = _reader.ReadBytes(2); // padding
            var detailSize = _reader.ReadUInt32();
            var extraDataOff = _reader.ReadUInt32();

            // Skip stack frames
            _reader.BaseStream.Seek(stackDepth * 8L, SeekOrigin.Current);

            var path = "";
            var props = new Dictionary<string, string>();

            if (detailSize > 0)
            {
                var detailBytes = _reader.ReadBytes((int)Math.Min(detailSize, 8192));
                ParseDetail(eventClass, operation, detailBytes, out path, props);
            }

            // Parse extra data (e.g., registry value data)
            if (extraDataOff > 0)
            {
                _reader.BaseStream.Seek(offset + extraDataOff, SeekOrigin.Begin);
                ParseExtraData(eventClass, operation, props);
            }

            return new PmlEventDetail { Path = path, Properties = props };
        }
    }

    public string ReadEventPath(int eventIndex)
    {
        var detail = ReadEventDetail(eventIndex);
        return detail.Path;
    }

    public IEnumerable<PmlEvent> EnumerateEvents(int startIndex = 0, int count = -1)
    {
        int end = count < 0 ? EventCount : Math.Min(startIndex + count, EventCount);
        for (int i = startIndex; i < end; i++)
        {
            yield return ReadEvent(i);
        }
    }

    public List<(int Index, PmlEvent Event)> SearchEvents(
        string? processName = null,
        uint? pid = null,
        EventClass? eventClass = null,
        string? operationName = null,
        string? pathContains = null,
        uint? result = null,
        string? resultName = null,
        DateTime? afterTime = null,
        DateTime? beforeTime = null,
        double? minDurationMs = null,
        int maxResults = 100,
        int startIndex = 0)
    {
        var results = new List<(int, PmlEvent)>();
        uint? resultFilter = result;
        if (resultFilter == null && resultName != null)
        {
            resultFilter = ResolveResultName(resultName);
        }

        for (int i = startIndex; i < EventCount && results.Count < maxResults; i++)
        {
            var evt = ReadEvent(i);
            ResolveEvent(evt);

            if (eventClass.HasValue && evt.EventClass != eventClass.Value) continue;
            if (pid.HasValue && evt.ProcessId != pid.Value) continue;
            if (processName != null && (evt.ProcessName == null || !evt.ProcessName.Contains(processName, StringComparison.OrdinalIgnoreCase))) continue;
            if (operationName != null && !evt.OperationName.Contains(operationName, StringComparison.OrdinalIgnoreCase)) continue;
            if (resultFilter.HasValue && evt.Result != resultFilter.Value) continue;
            if (afterTime.HasValue && evt.Timestamp < afterTime.Value) continue;
            if (beforeTime.HasValue && evt.Timestamp > beforeTime.Value) continue;
            if (minDurationMs.HasValue && evt.DurationMs < minDurationMs.Value) continue;

            if (pathContains != null)
            {
                var path = ReadEventPath(i);
                if (!path.Contains(pathContains, StringComparison.OrdinalIgnoreCase)) continue;
                evt.Path = path;
            }

            results.Add((i, evt));
        }

        return results;
    }

    public void ResolveEvent(PmlEvent evt)
    {
        var proc = GetProcessByIndex(evt.ProcessIndex);
        if (proc != null)
        {
            evt.ProcessName = proc.ProcessName;
            evt.ProcessId = proc.ProcessId;
        }
    }

    public TimeSpan GetRelativeTime(PmlEvent evt)
    {
        return evt.Timestamp - _firstEventTime;
    }

    /// <summary>
    /// Builds a process tree from parent-child relationships.
    /// Returns (roots, childrenMap) where roots are processes with no known parent in the capture.
    /// </summary>
    public (List<PmlProcessRecord> Roots, Dictionary<uint, List<PmlProcessRecord>> ChildrenByPid) BuildProcessTree()
    {
        var childrenByPid = new Dictionary<uint, List<PmlProcessRecord>>();
        var pidSet = new HashSet<uint>();

        foreach (var p in _processes!)
            pidSet.Add(p.ProcessId);

        foreach (var p in _processes)
        {
            if (!childrenByPid.ContainsKey(p.ParentProcessId))
                childrenByPid[p.ParentProcessId] = [];
            childrenByPid[p.ParentProcessId].Add(p);
        }

        var roots = _processes
            .Where(p => !pidSet.Contains(p.ParentProcessId) || p.ParentProcessId == 0)
            .OrderBy(p => p.ProcessName)
            .ToList();

        return (roots, childrenByPid);
    }

    private void ResolveStackFrame(PmlStackFrame frame, uint processIndex)
    {
        var proc = GetProcessByIndex(processIndex);
        if (proc == null) return;

        foreach (var mod in proc.Modules)
        {
            if (frame.Address >= mod.BaseAddress && frame.Address < mod.BaseAddress + mod.Size)
            {
                frame.ModuleName = System.IO.Path.GetFileName(mod.Path);
                frame.ModulePath = mod.Path;
                frame.ModuleOffset = frame.Address - mod.BaseAddress;
                return;
            }
        }
    }

    private void ParseDetail(EventClass eventClass, uint operation, byte[] detailBytes, out string path, Dictionary<string, string> props)
    {
        path = "";
        if (detailBytes.Length < 4) return;

        try
        {
            if (eventClass == EventClass.Registry)
            {
                ParseRegistryDetail(operation, detailBytes, out path, props);
            }
            else if (eventClass == EventClass.FileSystem)
            {
                ParseFileSystemDetail(operation, detailBytes, out path, props);
            }
            else if (eventClass == EventClass.Network)
            {
                ParseNetworkDetail(operation, detailBytes, out path, props);
            }
            else if (eventClass == EventClass.Process)
            {
                ParseProcessDetail(operation, detailBytes, out path, props);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Console.Error.WriteLine($"Warning: Failed to parse detail for {eventClass}/{operation}: {ex.Message}");
        }
    }

    private static void ParseRegistryDetail(uint operation, byte[] data, out string path, Dictionary<string, string> props)
    {
        path = "";

        if (data.Length < 12) return;

        var flags = BitConverter.ToUInt32(data, 0);
        var info = BitConverter.ToUInt32(data, 4);
        _ = BitConverter.ToUInt32(data, 8); // sub-type

        // Extract path (ASCII null-terminated starting at offset 12)
        if (data.Length > 12)
        {
            int pathEnd = Array.IndexOf<byte>(data, 0, 12);
            if (pathEnd < 0) pathEnd = data.Length;
            if (pathEnd > 12)
                path = Encoding.ASCII.GetString(data, 12, pathEnd - 12);
        }

        // Parse flags for desired access info
        if (operation == RegistryOperation.RegOpenKey || operation == RegistryOperation.RegCreateKey)
        {
            props["Desired Access"] = FormatRegistryAccess(flags);
        }

        if (operation == RegistryOperation.RegQueryValue || operation == RegistryOperation.RegSetValue ||
            operation == RegistryOperation.RegEnumValue)
        {
            if (info > 0 && info < 0x10000)
                props["Length"] = info.ToString();
        }

        if (operation == RegistryOperation.RegQueryKey || operation == RegistryOperation.RegEnumKey)
        {
            props["Query"] = FormatRegQueryInfoClass(flags);
        }
    }

    private void ParseExtraData(EventClass eventClass, uint operation, Dictionary<string, string> props)
    {
        try
        {
            if (eventClass == EventClass.Registry)
            {
                // Extra data format for registry:
                // [0-3] uint32 total_size
                // [4-5] uint16 reserved
                // [6-9] uint32 reg_type
                // [10-13] uint32 data_length
                // [14+] value data
                var totalSize = _reader.ReadUInt32();
                if (totalSize < 14 || totalSize > 1_000_000) return;

                _ = _reader.ReadUInt16(); // reserved
                var regType = _reader.ReadUInt32();
                var dataLength = _reader.ReadUInt32();

                props["Type"] = FormatRegType(regType);
                props["Length"] = dataLength.ToString();

                if (dataLength > 0 && dataLength < 10000)
                {
                    var valueBytes = _reader.ReadBytes((int)Math.Min(dataLength, 4096));
                    props["Data"] = FormatRegValue(regType, valueBytes);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Console.Error.WriteLine($"Warning: Failed to parse extra data for {eventClass}/{operation}: {ex.Message}");
        }
    }

    private static void ParseFileSystemDetail(uint operation, byte[] data, out string path, Dictionary<string, string> props)
    {
        path = "";
        if (data.Length < 4) return;

        // FileSystem details vary by operation. Path is typically not inline in the detail
        // for most FS operations - it's derived from file handles tracked by ProcMon.
        // The detail bytes contain operation-specific flags and parameters.

        // Try to extract any embedded path string
        path = TryExtractStringFromBytes(data, 0);

        if (operation == FileSystemOperation.CreateFile && data.Length >= 8)
        {
            var accessMask = BitConverter.ToUInt32(data, 0);
            if (accessMask != 0)
                props["Desired Access"] = FormatFileAccess(accessMask);
        }
        else if (operation == FileSystemOperation.ReadFile || operation == FileSystemOperation.WriteFile)
        {
            if (data.Length >= 16)
            {
                var length = BitConverter.ToUInt32(data, 0);
                if (length > 0 && length < 0x10000000)
                    props["Length"] = length.ToString("N0");
            }
        }
        else if (operation == FileSystemOperation.LockUnlockFile)
        {
            if (data.Length >= 8)
                props["Exclusive"] = (data[0] != 0) ? "True" : "False";
        }
    }

    private static void ParseNetworkDetail(uint operation, byte[] data, out string path, Dictionary<string, string> props)
    {
        path = "";

        // Network detail: connection metadata followed by optional path
        // Look for an embedded ASCII path (typically file path or URL)
        if (data.Length > 0x44)
        {
            // Path is often at offset 0x44+ prefixed with flags
            for (int i = 0x40; i < data.Length - 4; i++)
            {
                if (data[i] >= 0x20 && data[i] < 0x7F)
                {
                    int end = i;
                    while (end < data.Length && data[end] >= 0x20 && data[end] < 0x7F) end++;
                    if (end - i > 3)
                    {
                        path = Encoding.ASCII.GetString(data, i, end - i);
                        break;
                    }
                }
            }
        }

        // Extract port/protocol info if available
        if (data.Length >= 16)
        {
            var protocol = data[12];
            if (protocol == 6) props["Protocol"] = "TCP";
            else if (protocol == 17) props["Protocol"] = "UDP";
            else if (protocol > 0) props["Protocol"] = $"IP({protocol})";
        }
    }

    private static void ParseProcessDetail(uint operation, byte[] data, out string path, Dictionary<string, string> props)
    {
        path = TryExtractStringFromBytes(data, 0);
    }

    private static string FormatRegType(uint type) => type switch
    {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => $"REG_TYPE({type})"
    };

    private static string FormatRegValue(uint type, byte[] data)
    {
        try
        {
            switch (type)
            {
                case 1: // REG_SZ
                case 2: // REG_EXPAND_SZ
                case 6: // REG_LINK
                    return Encoding.Unicode.GetString(data).TrimEnd('\0');

                case 4: // REG_DWORD
                    if (data.Length >= 4)
                        return $"0x{BitConverter.ToUInt32(data, 0):X8} ({BitConverter.ToUInt32(data, 0)})";
                    break;

                case 11: // REG_QWORD
                    if (data.Length >= 8)
                        return $"0x{BitConverter.ToUInt64(data, 0):X16}";
                    break;

                case 3: // REG_BINARY
                    var hex = BitConverter.ToString(data, 0, Math.Min(data.Length, 64)).Replace("-", " ");
                    if (data.Length > 64) hex += "...";
                    return hex;

                case 7: // REG_MULTI_SZ
                    var multi = Encoding.Unicode.GetString(data).TrimEnd('\0');
                    return multi.Replace("\0", " | ");
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Fall through to hex fallback
        }

        // Fallback: hex
        var fallback = BitConverter.ToString(data, 0, Math.Min(data.Length, 32)).Replace("-", " ");
        if (data.Length > 32) fallback += "...";
        return fallback;
    }

    private static string FormatRegistryAccess(uint flags)
    {
        var parts = new List<string>();
        // Common registry key access rights
        if ((flags & 0x0001) != 0) parts.Add("Query Value");
        if ((flags & 0x0002) != 0) parts.Add("Set Value");
        if ((flags & 0x0004) != 0) parts.Add("Create Sub Key");
        if ((flags & 0x0008) != 0) parts.Add("Enumerate Sub Keys");
        if ((flags & 0x0010) != 0) parts.Add("Notify");
        if ((flags & 0x0020) != 0) parts.Add("Create Link");
        if ((flags & 0x20000) != 0) parts.Add("Read");
        if ((flags & 0x40000) != 0) parts.Add("Write");
        if (parts.Count == 0) return $"0x{flags:X}";
        return string.Join(", ", parts);
    }

    private static string FormatRegQueryInfoClass(uint flags)
    {
        var cls = flags & 0x7FFF; // mask off high bits
        return cls switch
        {
            0 => "Name",
            1 => "HandleTags",
            3 => "HandleTable",
            7 => "KeyCachedInformation",
            _ => $"InfoClass({cls})"
        };
    }

    private static string FormatFileAccess(uint access)
    {
        var parts = new List<string>();
        if ((access & 0x80000000) != 0) parts.Add("Generic Read");
        if ((access & 0x40000000) != 0) parts.Add("Generic Write");
        if ((access & 0x20000000) != 0) parts.Add("Generic Execute");
        if ((access & 0x10000000) != 0) parts.Add("Generic All");
        if ((access & 0x0001) != 0) parts.Add("Read Data");
        if ((access & 0x0002) != 0) parts.Add("Write Data");
        if ((access & 0x0004) != 0) parts.Add("Append Data");
        if ((access & 0x0008) != 0) parts.Add("Read EA");
        if ((access & 0x0010) != 0) parts.Add("Write EA");
        if ((access & 0x0020) != 0) parts.Add("Execute");
        if ((access & 0x0040) != 0) parts.Add("Delete Child");
        if ((access & 0x0080) != 0) parts.Add("Read Attributes");
        if ((access & 0x0100) != 0) parts.Add("Write Attributes");
        if ((access & 0x10000) != 0) parts.Add("Delete");
        if ((access & 0x20000) != 0) parts.Add("Read Control");
        if ((access & 0x40000) != 0) parts.Add("Write DAC");
        if ((access & 0x80000) != 0) parts.Add("Write Owner");
        if ((access & 0x100000) != 0) parts.Add("Synchronize");
        if (parts.Count == 0) return $"0x{access:X}";
        return string.Join(", ", parts);
    }

    private PmlHeader ReadHeader()
    {
        _reader.BaseStream.Seek(0, SeekOrigin.Begin);

        var magic = Encoding.ASCII.GetString(_reader.ReadBytes(4));
        if (magic != PmlMagic)
            throw new InvalidDataException($"Not a PML file (magic: '{magic}', expected '{PmlMagic}')");
        var version = _reader.ReadUInt32();
        if (version != SupportedVersion)
            throw new InvalidDataException($"Unsupported PML version {version} (only version {SupportedVersion} is supported)");
        var arch = _reader.ReadUInt32();

        var computerNameBytes = _reader.ReadBytes(32);
        var computerName = Encoding.Unicode.GetString(computerNameBytes).TrimEnd('\0');

        var systemRootBytes = _reader.ReadBytes(520);
        var systemRoot = Encoding.Unicode.GetString(systemRootBytes).TrimEnd('\0');

        _reader.BaseStream.Seek(HeaderEventCountOffset, SeekOrigin.Begin);
        var eventCount = _reader.ReadUInt32();

        _reader.BaseStream.Seek(HeaderOffsetsStart, SeekOrigin.Begin);
        var eventsOffset = _reader.ReadInt64();
        var eventOffsetTableOffset = _reader.ReadInt64();
        var processRecordsOffset = _reader.ReadInt64();
        var stringTableOffset = _reader.ReadInt64();
        var iconSectionOffset = _reader.ReadInt64();

        _reader.BaseStream.Seek(HeaderWindowsBuildOffset, SeekOrigin.Begin);
        var windowsBuild = _reader.ReadUInt32();

        _reader.BaseStream.Seek(HeaderHostInfoOffset, SeekOrigin.Begin);
        var hostInfoOffset = _reader.ReadInt64();

        return new PmlHeader
        {
            Magic = magic,
            Version = version,
            Architecture = arch,
            ComputerName = computerName,
            SystemRoot = systemRoot,
            EventCount = eventCount,
            EventsOffset = eventsOffset,
            EventOffsetTableOffset = eventOffsetTableOffset,
            ProcessRecordsOffset = processRecordsOffset,
            StringTableOffset = stringTableOffset,
            IconSectionOffset = iconSectionOffset,
            HostInfoOffset = hostInfoOffset,
            WindowsBuild = windowsBuild
        };
    }

    private string[] ReadStringTable()
    {
        _reader.BaseStream.Seek(_header!.StringTableOffset, SeekOrigin.Begin);
        var count = _reader.ReadUInt32();
        if (count > MaxStringTableEntries)
            throw new InvalidDataException($"String table count {count} exceeds maximum of {MaxStringTableEntries}");
        var offsets = new uint[count];
        for (int i = 0; i < count; i++)
            offsets[i] = _reader.ReadUInt32();

        var strings = new string[count];
        for (int i = 0; i < count; i++)
        {
            _reader.BaseStream.Seek(_header.StringTableOffset + offsets[i], SeekOrigin.Begin);
            var byteLen = _reader.ReadUInt32();
            if (byteLen > 0 && byteLen < 1_000_000)
            {
                var strBytes = _reader.ReadBytes((int)byteLen);
                strings[i] = Encoding.Unicode.GetString(strBytes).TrimEnd('\0');
            }
            else
            {
                strings[i] = "";
            }
        }

        return strings;
    }

    private long[] ReadEventOffsets()
    {
        _reader.BaseStream.Seek(_header!.EventOffsetTableOffset, SeekOrigin.Begin);
        var offsets = new long[_header.EventCount];

        for (int i = 0; i < _header.EventCount; i++)
        {
            offsets[i] = _reader.ReadUInt32();
            _ = _reader.ReadByte(); // flag byte
        }

        return offsets;
    }

    private PmlProcessRecord[] ReadProcessRecords()
    {
        var sectionStart = _header!.ProcessRecordsOffset;
        _reader.BaseStream.Seek(sectionStart, SeekOrigin.Begin);

        var count = _reader.ReadUInt32();
        var processIndices = new uint[count];
        for (int i = 0; i < count; i++)
            processIndices[i] = _reader.ReadUInt32();

        var recordOffsets = new uint[count];
        for (int i = 0; i < count; i++)
            recordOffsets[i] = _reader.ReadUInt32();

        var records = new PmlProcessRecord[count];
        for (int i = 0; i < count; i++)
        {
            _reader.BaseStream.Seek(sectionStart + recordOffsets[i], SeekOrigin.Begin);
            records[i] = ReadSingleProcessRecord();
        }

        return records;
    }

    private PmlProcessRecord ReadSingleProcessRecord()
    {
        // +0x00
        var processIndex = _reader.ReadUInt32();
        var pid = _reader.ReadUInt32();
        var ppid = _reader.ReadUInt32();
        var authId = _reader.ReadUInt32();
        // +0x10
        var sessionId = _reader.ReadUInt32();
        _ = _reader.ReadUInt32(); // reserved
        var is64bit = _reader.ReadUInt32();
        _ = _reader.ReadUInt32(); // unknown field
        // +0x20
        var startTimeFt = _reader.ReadInt64();
        _ = _reader.ReadBytes(12); // reserved
        _ = _reader.ReadUInt32(); // unknown
        // +0x38: 8 string indices
        var integrityIdx = _reader.ReadUInt32();
        var userIdx = _reader.ReadUInt32();
        var nameIdx = _reader.ReadUInt32();
        var imagePathIdx = _reader.ReadUInt32();
        var cmdLineIdx = _reader.ReadUInt32();
        var companyIdx = _reader.ReadUInt32();
        var versionIdx = _reader.ReadUInt32();
        var descIdx = _reader.ReadUInt32();
        // +0x58: 4 additional fields
        var virtualized = _reader.ReadUInt32(); // field1: virtualization related
        _ = _reader.ReadUInt32(); // field2
        _ = _reader.ReadUInt32(); // field3
        _ = _reader.ReadUInt32(); // field4
        // +0x68: module count
        var moduleCount = _reader.ReadUInt32();

        var startTime = startTimeFt > 0 ? DateTime.FromFileTimeUtc(startTimeFt) : DateTime.MinValue;

        // +0x6C: module records (64 bytes each)
        var modules = new List<PmlModule>();
        for (int m = 0; m < moduleCount; m++)
        {
            try
            {
                modules.Add(ReadModuleRecord());
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Console.Error.WriteLine($"Warning: Failed to read module {m} for process: {ex.Message}");
                break;
            }
        }

        return new PmlProcessRecord
        {
            ProcessIndex = processIndex,
            ProcessId = pid,
            ParentProcessId = ppid,
            AuthenticationId = authId,
            SessionId = sessionId,
            Is64Bit = is64bit == 1,
            Virtualized = virtualized != 0,
            StartTime = startTime,
            IntegrityLevel = GetString(integrityIdx),
            UserName = GetString(userIdx),
            ProcessName = GetString(nameIdx),
            ImagePath = GetString(imagePathIdx),
            CommandLine = GetString(cmdLineIdx),
            CompanyName = GetString(companyIdx),
            Version = GetString(versionIdx),
            Description = GetString(descIdx),
            Modules = modules
        };
    }

    private PmlModule ReadModuleRecord()
    {
        _ = _reader.ReadUInt32(); // field1
        _ = _reader.ReadUInt32(); // field2
        var baseAddr = _reader.ReadUInt64();
        var size = _reader.ReadUInt32();
        var pathIdx = _reader.ReadUInt32();
        var versionIdx = _reader.ReadUInt32();
        var companyIdx = _reader.ReadUInt32();
        var descIdx = _reader.ReadUInt32();
        var peTimestamp = _reader.ReadUInt32();
        _ = _reader.ReadBytes(12); // reserved
        _ = _reader.ReadUInt32(); // duplicate size
        _ = _reader.ReadBytes(8); // reserved

        var time = peTimestamp > 0
            ? DateTimeOffset.FromUnixTimeSeconds(peTimestamp).UtcDateTime
            : DateTime.MinValue;

        return new PmlModule
        {
            BaseAddress = baseAddr,
            Size = size,
            Path = GetString(pathIdx),
            Version = GetString(versionIdx),
            Company = GetString(companyIdx),
            Description = GetString(descIdx),
            Timestamp = time
        };
    }

    private PmlEvent ReadEventAt(long offset)
    {
        var processIdx = _reader.ReadUInt32();
        var threadId = _reader.ReadUInt32();
        var eventClass = (EventClass)_reader.ReadUInt32();
        var operation = _reader.ReadUInt32();
        var sequence = _reader.ReadUInt32();
        _ = _reader.ReadUInt32(); // context/flags
        var duration = _reader.ReadUInt32();
        var timestampFt = _reader.ReadInt64();
        var result = _reader.ReadUInt32();
        var stackDepth = _reader.ReadUInt16();
        _ = _reader.ReadUInt16(); // padding
        var detailSize = _reader.ReadUInt32();
        var extraOff = _reader.ReadUInt32();

        var timestamp = timestampFt > 0 ? DateTime.FromFileTimeUtc(timestampFt) : DateTime.MinValue;

        return new PmlEvent
        {
            ProcessIndex = processIdx,
            ThreadId = threadId,
            EventClass = eventClass,
            Operation = operation,
            Sequence = sequence,
            Duration100Ns = duration,
            Timestamp = timestamp,
            Result = result,
            StackDepth = stackDepth,
            DetailSize = detailSize,
            ExtraDataOffset = extraOff,
            FileOffset = offset
        };
    }

    private static string TryExtractStringFromBytes(byte[] data, int startOffset)
    {
        for (int i = startOffset; i < data.Length - 2; i++)
        {
            if (data[i] >= 0x20 && data[i] < 0x7F)
            {
                int end = i;
                while (end < data.Length && data[end] >= 0x20 && data[end] < 0x7F)
                    end++;
                if (end - i > 3)
                    return Encoding.ASCII.GetString(data, i, end - i);
            }
        }
        return "";
    }

    private string GetString(uint index)
    {
        if (_stringTable == null || index >= _stringTable.Length) return "";
        return _stringTable[index];
    }

    public static uint? ResolveResultName(string name)
    {
        var upper = name.ToUpperInvariant();
        if (upper == "SUCCESS") return 0;
        if (upper == "NAME_NOT_FOUND") return 0xC0000034;
        if (upper == "ACCESS_DENIED") return 0xC0000022;
        if (upper == "PATH_NOT_FOUND") return 0xC000003A;
        if (upper == "NO_MORE_FILES") return 0x80000006;
        if (upper == "BUFFER_OVERFLOW") return 0x80000005;
        if (upper == "END_OF_FILE") return 0xC0000011;
        if (upper == "SHARING_VIOLATION") return 0xC0000043;
        if (upper == "NOT_FOUND") return 0xC0000225;
        if (upper == "REPARSE") return 0x00000104;
        if (upper == "PENDING") return 0x00000103;
        if (upper.StartsWith("0X") && uint.TryParse(upper[2..], System.Globalization.NumberStyles.HexNumber, null, out var hex))
            return hex;
        return null;
    }

    public void Dispose()
    {
        _reader.Dispose();
    }
}
