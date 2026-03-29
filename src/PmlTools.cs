using System.ComponentModel;
using System.Globalization;
using System.Text;
using ModelContextProtocol.Server;

namespace ProcMonMcp;

[McpServerToolType]
public sealed class PmlTools
{
    private static volatile PmlReader? _reader;
    private static string? _loadedFile;
    private static readonly object _initLock = new();

    private static PmlReader GetReader()
    {
        var reader = _reader;
        if (reader == null)
            throw new InvalidOperationException("No PML file loaded. Call load_pml first.");
        return reader;
    }

    [McpServerTool(Name = "load_pml"), Description("Load a Process Monitor .PML log file for analysis. Must be called before any other tool.")]
    public static string LoadPml(
        [Description("Full path to the .PML file")] string filePath)
    {
        lock (_initLock)
        {
            _reader?.Dispose();
            _reader = null;
            _loadedFile = null;

            if (!File.Exists(filePath))
                return $"Error: File not found: {filePath}";

            try
            {
                var reader = new PmlReader(filePath);
                reader.Initialize();
                _reader = reader;
                _loadedFile = filePath;

                var h = reader.Header;
                return $"""
                    PML file loaded successfully.
                    File: {filePath}
                    Magic: {h.Magic}, Version: {h.Version}
                    Computer: {h.ComputerName}
                    Architecture: {h.ArchitectureString}
                    System Root: {h.SystemRoot}
                    Windows Build: {h.WindowsBuild}
                    Total Events: {h.EventCount:N0}
                    Processes: {reader.Processes.Count}
                    """;
            }
            catch (Exception ex)
            {
                return $"Error loading PML file: {ex.Message}";
            }
        }
    }

    [McpServerTool(Name = "get_pml_info"), Description("Get header information and statistics about the currently loaded PML file.")]
    public static string GetPmlInfo()
    {
        var reader = GetReader();
        var h = reader.Header;

        var classCounts = new Dictionary<EventClass, int>();
        var sampleSize = Math.Min(reader.EventCount, 10000);
        for (int i = 0; i < sampleSize; i++)
        {
            var evt = reader.ReadEvent(i);
            classCounts.TryGetValue(evt.EventClass, out var c);
            classCounts[evt.EventClass] = c + 1;
        }

        var sb = new StringBuilder();
        sb.AppendLine($"File: {_loadedFile}");
        sb.AppendLine($"Format: {h.Magic} version {h.Version}");
        sb.AppendLine($"Computer: {h.ComputerName}");
        sb.AppendLine($"Architecture: {h.ArchitectureString}");
        sb.AppendLine($"System Root: {h.SystemRoot}");
        sb.AppendLine($"Windows Build: {h.WindowsBuild}");
        sb.AppendLine($"Total Events: {h.EventCount:N0}");
        sb.AppendLine($"Unique Processes: {reader.Processes.Count}");
        sb.AppendLine();
        sb.AppendLine($"Event class distribution (sampled from first {sampleSize:N0} events):");
        foreach (var kv in classCounts.OrderByDescending(x => x.Value))
            sb.AppendLine($"  {kv.Key}: {kv.Value:N0} ({100.0 * kv.Value / sampleSize:F1}%)");

        if (reader.EventCount > 0)
        {
            var first = reader.ReadEvent(0);
            var last = reader.ReadEvent(reader.EventCount - 1);
            sb.AppendLine();
            sb.AppendLine($"Time range: {first.Timestamp:yyyy-MM-dd HH:mm:ss.fff} to {last.Timestamp:yyyy-MM-dd HH:mm:ss.fff} UTC");
            sb.AppendLine($"Duration: {last.Timestamp - first.Timestamp}");
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "list_processes"), Description("List all processes recorded in the PML file with PID, parent PID, user, integrity, architecture, virtualized status, and command line.")]
    public static string ListProcesses(
        [Description("Optional filter: only show processes whose name contains this string")] string? nameFilter = null,
        [Description("Optional filter: only show this specific PID")] uint? pid = null,
        [Description("Max results to return (default 50)")] int maxResults = 50)
    {
        var reader = GetReader();
        var procs = reader.Processes.AsEnumerable();

        if (nameFilter != null)
            procs = procs.Where(p => p.ProcessName.Contains(nameFilter, StringComparison.OrdinalIgnoreCase));
        if (pid.HasValue)
            procs = procs.Where(p => p.ProcessId == pid.Value);

        var list = procs.Take(maxResults).ToList();
        var sb = new StringBuilder();
        sb.AppendLine($"Processes ({list.Count} shown, {reader.Processes.Count} total):");
        sb.AppendLine();

        foreach (var p in list)
        {
            sb.AppendLine($"[{p.ProcessIndex}] {p.ProcessName} (PID: {p.ProcessId}, PPID: {p.ParentProcessId})");
            sb.AppendLine($"  User: {p.UserName} | Integrity: {p.IntegrityLevel} | {(p.Is64Bit ? "64-bit" : "32-bit")} | Virtualized: {p.Virtualized}");
            sb.AppendLine($"  Path: {p.ImagePath}");
            if (!string.IsNullOrEmpty(p.CommandLine))
                sb.AppendLine($"  Cmd: {Truncate(p.CommandLine, 200)}");
            if (!string.IsNullOrEmpty(p.Description))
                sb.AppendLine($"  Desc: {p.Description} ({p.CompanyName}) v{p.Version}");
            sb.AppendLine($"  Session: {p.SessionId} | Auth ID: 0x{p.AuthenticationId:X} | Started: {p.StartTime:yyyy-MM-dd HH:mm:ss.fff} UTC | Modules: {p.Modules.Count}");
            sb.AppendLine();
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "get_process_details"), Description("Get detailed information about a specific process including all loaded modules with addresses, sizes, and version info.")]
    public static string GetProcessDetails(
        [Description("Process index (from list_processes) OR PID. Set is_pid=true if providing a PID.")] uint id,
        [Description("If true, treat 'id' as a PID instead of process index")] bool isPid = false)
    {
        var reader = GetReader();
        var proc = isPid ? reader.GetProcessByPid(id) : reader.GetProcessByIndex(id);

        if (proc == null)
            return $"Process not found with {(isPid ? "PID" : "index")} {id}";

        var sb = new StringBuilder();
        sb.AppendLine($"Process: {proc.ProcessName}");
        sb.AppendLine($"  PID: {proc.ProcessId}");
        sb.AppendLine($"  Parent PID: {proc.ParentProcessId}");
        sb.AppendLine($"  User: {proc.UserName}");
        sb.AppendLine($"  Integrity: {proc.IntegrityLevel}");
        sb.AppendLine($"  Architecture: {(proc.Is64Bit ? "64-bit" : "32-bit")}");
        sb.AppendLine($"  Virtualized: {proc.Virtualized}");
        sb.AppendLine($"  Image Path: {proc.ImagePath}");
        sb.AppendLine($"  Command Line: {proc.CommandLine}");
        sb.AppendLine($"  Description: {proc.Description}");
        sb.AppendLine($"  Company: {proc.CompanyName}");
        sb.AppendLine($"  Version: {proc.Version}");
        sb.AppendLine($"  Start Time: {proc.StartTime:yyyy-MM-dd HH:mm:ss.fff} UTC");
        sb.AppendLine($"  Session ID: {proc.SessionId}");
        sb.AppendLine($"  Auth ID: 0x{proc.AuthenticationId:X}");
        sb.AppendLine();
        sb.AppendLine($"Loaded Modules ({proc.Modules.Count}):");

        foreach (var m in proc.Modules.OrderBy(x => x.BaseAddress))
        {
            sb.AppendLine($"  0x{m.BaseAddress:X16} Size: 0x{m.Size:X} {Path.GetFileName(m.Path)}");
            sb.AppendLine($"    {m.Path}");
            if (!string.IsNullOrEmpty(m.Description))
                sb.AppendLine($"    {m.Description} ({m.Company}) v{m.Version}");
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "get_events"), Description("Get a range of events by index. Shows sequence, time, process, operation, result, duration, and category.")]
    public static string GetEvents(
        [Description("Starting event index (0-based)")] int startIndex = 0,
        [Description("Number of events to return (default 25, max 100)")] int count = 25)
    {
        var reader = GetReader();
        count = Math.Clamp(count, 1, 100);
        startIndex = Math.Clamp(startIndex, 0, reader.EventCount - 1);

        var sb = new StringBuilder();
        sb.AppendLine($"Events {startIndex} to {Math.Min(startIndex + count, reader.EventCount) - 1} of {reader.EventCount:N0}:");
        sb.AppendLine();

        for (int i = startIndex; i < Math.Min(startIndex + count, reader.EventCount); i++)
        {
            var evt = reader.ReadEvent(i);
            reader.ResolveEvent(evt);
            FormatEventLine(sb, i, evt, reader);
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "get_event_detail"), Description("Get full details of a specific event including path, parsed detail properties (registry type/length/data, file access flags, etc.), category, relative time, and completion time.")]
    public static string GetEventDetail(
        [Description("Event index (0-based)")] int eventIndex)
    {
        var reader = GetReader();
        if (eventIndex < 0 || eventIndex >= reader.EventCount)
            return $"Invalid event index. Valid range: 0 to {reader.EventCount - 1}";

        var evt = reader.ReadEvent(eventIndex);
        reader.ResolveEvent(evt);
        var detail = reader.ReadEventDetail(eventIndex);
        var relTime = reader.GetRelativeTime(evt);

        var sb = new StringBuilder();
        sb.AppendLine($"Event #{eventIndex} (Sequence: {evt.Sequence})");
        sb.AppendLine($"  Process: {evt.ProcessName} (PID: {evt.ProcessId})");
        sb.AppendLine($"  Thread ID: {evt.ThreadId}");
        sb.AppendLine($"  Class: {evt.EventClassName}");
        sb.AppendLine($"  Category: {evt.Category}");
        sb.AppendLine($"  Operation: {evt.OperationName}");
        sb.AppendLine($"  Date & Time: {evt.Timestamp:yyyy-MM-dd HH:mm:ss.fffffff} UTC");
        sb.AppendLine($"  Time of Day: {evt.Timestamp:HH:mm:ss.fffffff}");
        sb.AppendLine($"  Relative Time: +{relTime.TotalSeconds:F7}s");
        sb.AppendLine($"  Duration: {evt.DurationSeconds:F7}s ({evt.DurationMs:F3} ms)");
        sb.AppendLine($"  Completion Time: {evt.CompletionTime:yyyy-MM-dd HH:mm:ss.fffffff} UTC");
        sb.AppendLine($"  Result: {evt.ResultName}");
        sb.AppendLine($"  Path: {detail.Path}");
        sb.AppendLine($"  Stack Depth: {evt.StackDepth}");

        if (detail.Properties.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("  Detail:");
            foreach (var kv in detail.Properties)
                sb.AppendLine($"    {kv.Key}: {Truncate(kv.Value, 200)}");
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "get_event_stacktrace"), Description("Get the full stack trace for an event with K/U (Kernel/User) frame indicators and module+offset resolution.")]
    public static string GetEventStacktrace(
        [Description("Event index (0-based)")] int eventIndex)
    {
        var reader = GetReader();
        if (eventIndex < 0 || eventIndex >= reader.EventCount)
            return $"Invalid event index. Valid range: 0 to {reader.EventCount - 1}";

        var stack = reader.ReadStackTrace(eventIndex);
        var evt = reader.ReadEvent(eventIndex);
        reader.ResolveEvent(evt);

        var sb = new StringBuilder();
        sb.AppendLine($"Stack trace for event #{eventIndex} (Sequence: {stack.EventSequence})");
        sb.AppendLine($"  {evt.ProcessName} (PID: {evt.ProcessId}) - {evt.OperationName} - {evt.ResultName}");
        sb.AppendLine($"  Frames: {stack.Frames.Count}");
        sb.AppendLine();

        for (int i = 0; i < stack.Frames.Count; i++)
        {
            var f = stack.Frames[i];
            var modStr = f.ModuleName ?? "<unknown>";
            var location = f.ModuleName != null
                ? $"{f.ModuleName}+0x{f.ModuleOffset:X}"
                : $"0x{f.Address:X16}";

            sb.AppendLine($"  {f.FrameType} {i,3}  {modStr,-35} {location,-45} 0x{f.Address:x16}");
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "search_events"), Description("Search and filter events by various criteria including process, operation, path, result, time range, and duration.")]
    public static string SearchEvents(
        [Description("Filter by process name (substring match)")] string? processName = null,
        [Description("Filter by process ID")] uint? pid = null,
        [Description("Filter by event class: Process, Registry, FileSystem, Network, Profiling")] string? eventClass = null,
        [Description("Filter by operation name (substring match, e.g. 'CreateFile', 'RegQueryValue')")] string? operation = null,
        [Description("Filter by path substring")] string? pathContains = null,
        [Description("Filter by result name (e.g. 'SUCCESS', 'NAME_NOT_FOUND', 'ACCESS_DENIED') or hex code like '0xC0000034'")] string? result = null,
        [Description("Filter events after this time (ISO 8601 UTC)")] string? afterTime = null,
        [Description("Filter events before this time (ISO 8601 UTC)")] string? beforeTime = null,
        [Description("Filter events with duration >= this many milliseconds")] double? minDurationMs = null,
        [Description("Max results to return (default 50, max 200)")] int maxResults = 50,
        [Description("Start searching from this event index (default 0)")] int startIndex = 0)
    {
        var reader = GetReader();
        maxResults = Math.Clamp(maxResults, 1, 200);

        EventClass? ec = null;
        if (eventClass != null && Enum.TryParse<EventClass>(eventClass, true, out var parsed))
            ec = parsed;

        DateTime? after = null;
        if (afterTime != null)
        {
            if (!DateTime.TryParse(afterTime, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedAfter))
                return $"Invalid afterTime format: '{afterTime}'. Use ISO 8601 (e.g., 2024-01-15T10:30:00Z).";
            after = parsedAfter.ToUniversalTime();
        }
        DateTime? before = null;
        if (beforeTime != null)
        {
            if (!DateTime.TryParse(beforeTime, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedBefore))
                return $"Invalid beforeTime format: '{beforeTime}'. Use ISO 8601 (e.g., 2024-01-15T10:30:00Z).";
            before = parsedBefore.ToUniversalTime();
        }

        var results = reader.SearchEvents(
            processName: processName,
            pid: pid,
            eventClass: ec,
            operationName: operation,
            pathContains: pathContains,
            resultName: result,
            afterTime: after,
            beforeTime: before,
            minDurationMs: minDurationMs,
            maxResults: maxResults,
            startIndex: startIndex);

        var sb = new StringBuilder();
        sb.AppendLine($"Search results: {results.Count} events found (searched from index {startIndex}):");
        sb.AppendLine();

        foreach (var (idx, evt) in results)
        {
            FormatEventLine(sb, idx, evt, reader);
        }

        if (results.Count == maxResults)
            sb.AppendLine($"\n(Results limited to {maxResults}. Use startIndex={results[^1].Index + 1} to continue.)");

        return sb.ToString();
    }

    [McpServerTool(Name = "get_events_summary"), Description("Get a statistical summary of events: top processes, operations, results, categories, and time distribution.")]
    public static string GetEventsSummary(
        [Description("Number of events to sample for statistics (default 50000, 0 = all)")] int sampleSize = 50000)
    {
        var reader = GetReader();
        var total = reader.EventCount;
        var count = sampleSize <= 0 ? total : Math.Min(sampleSize, total);

        var processCounts = new Dictionary<string, int>();
        var opCounts = new Dictionary<string, int>();
        var resultCounts = new Dictionary<string, int>();
        var classCounts = new Dictionary<EventClass, int>();
        var categoryCounts = new Dictionary<string, int>();
        double maxDuration = 0;
        int errorCount = 0;

        for (int i = 0; i < count; i++)
        {
            var evt = reader.ReadEvent(i);
            reader.ResolveEvent(evt);

            var procName = evt.ProcessName ?? $"Unknown({evt.ProcessIndex})";
            processCounts.TryGetValue(procName, out var pc);
            processCounts[procName] = pc + 1;

            var opName = evt.OperationName;
            opCounts.TryGetValue(opName, out var oc);
            opCounts[opName] = oc + 1;

            var resName = evt.ResultName;
            resultCounts.TryGetValue(resName, out var rc);
            resultCounts[resName] = rc + 1;

            classCounts.TryGetValue(evt.EventClass, out var cc);
            classCounts[evt.EventClass] = cc + 1;

            var cat = evt.Category;
            categoryCounts.TryGetValue(cat, out var catc);
            categoryCounts[cat] = catc + 1;

            if (evt.DurationMs > maxDuration) maxDuration = evt.DurationMs;
            if (evt.Result != 0 && evt.Result != 0x00000103 && evt.Result != 0x00000104)
                errorCount++;
        }

        var sb = new StringBuilder();
        sb.AppendLine($"Event Summary (sampled {count:N0} of {total:N0} events):");
        sb.AppendLine();

        sb.AppendLine("By Event Class:");
        foreach (var kv in classCounts.OrderByDescending(x => x.Value))
            sb.AppendLine($"  {kv.Key,-15} {kv.Value,8:N0} ({100.0 * kv.Value / count:F1}%)");
        sb.AppendLine();

        sb.AppendLine("By Category:");
        foreach (var kv in categoryCounts.OrderByDescending(x => x.Value))
            sb.AppendLine($"  {kv.Key,-25} {kv.Value,8:N0} ({100.0 * kv.Value / count:F1}%)");
        sb.AppendLine();

        sb.AppendLine("Top 20 Processes:");
        foreach (var kv in processCounts.OrderByDescending(x => x.Value).Take(20))
            sb.AppendLine($"  {kv.Key,-40} {kv.Value,8:N0} ({100.0 * kv.Value / count:F1}%)");
        sb.AppendLine();

        sb.AppendLine("Top 20 Operations:");
        foreach (var kv in opCounts.OrderByDescending(x => x.Value).Take(20))
            sb.AppendLine($"  {kv.Key,-35} {kv.Value,8:N0} ({100.0 * kv.Value / count:F1}%)");
        sb.AppendLine();

        sb.AppendLine("Top 15 Results:");
        foreach (var kv in resultCounts.OrderByDescending(x => x.Value).Take(15))
            sb.AppendLine($"  {kv.Key,-30} {kv.Value,8:N0} ({100.0 * kv.Value / count:F1}%)");
        sb.AppendLine();

        sb.AppendLine($"Error/failure events: {errorCount:N0} ({100.0 * errorCount / count:F1}%)");
        sb.AppendLine($"Max event duration: {maxDuration:F3} ms");

        return sb.ToString();
    }

    [McpServerTool(Name = "search_by_path"), Description("Search for events that involve a specific file, registry key, or network path.")]
    public static string SearchByPath(
        [Description("Path substring to search for (case-insensitive)")] string pathContains,
        [Description("Optional: filter by event class (FileSystem, Registry, Network)")] string? eventClass = null,
        [Description("Max results (default 50)")] int maxResults = 50,
        [Description("Start from event index (default 0)")] int startIndex = 0)
    {
        var reader = GetReader();
        maxResults = Math.Clamp(maxResults, 1, 200);

        EventClass? ec = null;
        if (eventClass != null && Enum.TryParse<EventClass>(eventClass, true, out var parsed))
            ec = parsed;

        var results = reader.SearchEvents(
            pathContains: pathContains,
            eventClass: ec,
            maxResults: maxResults,
            startIndex: startIndex);

        var sb = new StringBuilder();
        sb.AppendLine($"Path search for '{pathContains}': {results.Count} results:");
        sb.AppendLine();

        foreach (var (idx, evt) in results)
        {
            reader.ResolveEvent(evt);
            sb.AppendLine($"  [{idx}] Seq:{evt.Sequence} {evt.Timestamp:HH:mm:ss.fff} {evt.ProcessName} ({evt.ProcessId}) {evt.OperationName} -> {evt.ResultName}");
            if (!string.IsNullOrEmpty(evt.Path))
                sb.AppendLine($"       Path: {Truncate(evt.Path, 150)}");
        }

        if (results.Count == maxResults)
            sb.AppendLine($"\n(Results limited to {maxResults}. Use startIndex={results[^1].Index + 1} to continue.)");

        return sb.ToString();
    }

    [McpServerTool(Name = "get_process_activity"), Description("Get a summary of all activity for a specific process: operation counts, result distribution, and sample events.")]
    public static string GetProcessActivity(
        [Description("Process name (substring match) or PID if is_pid=true")] string processIdentifier,
        [Description("If true, treat processIdentifier as a PID")] bool isPid = false,
        [Description("Max sample events to include (default 20)")] int sampleEvents = 20)
    {
        var reader = GetReader();

        uint? pid = null;
        string? procName = null;
        if (isPid && uint.TryParse(processIdentifier, out var parsedPid))
            pid = parsedPid;
        else
            procName = processIdentifier;

        var opCounts = new Dictionary<string, int>();
        var resultCounts = new Dictionary<string, int>();
        var classCounts = new Dictionary<EventClass, int>();
        var sampleList = new List<(int Index, PmlEvent Event)>();
        int totalMatches = 0;

        for (int i = 0; i < reader.EventCount; i++)
        {
            var evt = reader.ReadEvent(i);
            reader.ResolveEvent(evt);

            bool match = false;
            if (pid.HasValue && evt.ProcessId == pid.Value) match = true;
            if (procName != null && evt.ProcessName != null && evt.ProcessName.Contains(procName, StringComparison.OrdinalIgnoreCase)) match = true;

            if (!match) continue;
            totalMatches++;

            var op = evt.OperationName;
            opCounts.TryGetValue(op, out var oc);
            opCounts[op] = oc + 1;

            var res = evt.ResultName;
            resultCounts.TryGetValue(res, out var rc);
            resultCounts[res] = rc + 1;

            classCounts.TryGetValue(evt.EventClass, out var cc);
            classCounts[evt.EventClass] = cc + 1;

            if (sampleList.Count < sampleEvents)
                sampleList.Add((i, evt));
        }

        var sb = new StringBuilder();
        sb.AppendLine($"Activity for {(pid.HasValue ? $"PID {pid}" : $"'{procName}'")}: {totalMatches:N0} events");
        sb.AppendLine();

        sb.AppendLine("By Class:");
        foreach (var kv in classCounts.OrderByDescending(x => x.Value))
            sb.AppendLine($"  {kv.Key,-15} {kv.Value,8:N0}");
        sb.AppendLine();

        sb.AppendLine("Top Operations:");
        foreach (var kv in opCounts.OrderByDescending(x => x.Value).Take(15))
            sb.AppendLine($"  {kv.Key,-35} {kv.Value,8:N0}");
        sb.AppendLine();

        sb.AppendLine("Results:");
        foreach (var kv in resultCounts.OrderByDescending(x => x.Value).Take(10))
            sb.AppendLine($"  {kv.Key,-30} {kv.Value,8:N0}");
        sb.AppendLine();

        sb.AppendLine($"Sample Events (first {sampleList.Count}):");
        foreach (var (idx, evt) in sampleList)
        {
            FormatEventLine(sb, idx, evt, reader);
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "find_errors"), Description("Find events with error/failure results (non-SUCCESS, non-PENDING, non-REPARSE).")]
    public static string FindErrors(
        [Description("Optional: filter by process name")] string? processName = null,
        [Description("Optional: filter by specific result name (e.g. 'ACCESS_DENIED')")] string? resultFilter = null,
        [Description("Optional: filter by event class")] string? eventClass = null,
        [Description("Max results (default 50)")] int maxResults = 50,
        [Description("Start from event index (default 0)")] int startIndex = 0)
    {
        var reader = GetReader();
        maxResults = Math.Clamp(maxResults, 1, 200);

        EventClass? ec = null;
        if (eventClass != null && Enum.TryParse<EventClass>(eventClass, true, out var parsed))
            ec = parsed;

        var results = new List<(int Index, PmlEvent Event)>();

        for (int i = startIndex; i < reader.EventCount && results.Count < maxResults; i++)
        {
            var evt = reader.ReadEvent(i);

            if (evt.Result == 0 || evt.Result == 0x00000103 || evt.Result == 0x00000104)
                continue;

            if (ec.HasValue && evt.EventClass != ec.Value) continue;

            reader.ResolveEvent(evt);

            if (processName != null && (evt.ProcessName == null || !evt.ProcessName.Contains(processName, StringComparison.OrdinalIgnoreCase)))
                continue;

            if (resultFilter != null && !evt.ResultName.Contains(resultFilter, StringComparison.OrdinalIgnoreCase))
                continue;

            results.Add((i, evt));
        }

        var sb = new StringBuilder();
        sb.AppendLine($"Error events: {results.Count} found:");
        sb.AppendLine();

        foreach (var (idx, evt) in results)
        {
            FormatEventLine(sb, idx, evt, reader);
        }

        if (results.Count == maxResults)
            sb.AppendLine($"\n(Limited to {maxResults}. Use startIndex={results[^1].Index + 1} to continue.)");

        return sb.ToString();
    }

    [McpServerTool(Name = "find_slow_events"), Description("Find the slowest events by duration.")]
    public static string FindSlowEvents(
        [Description("Minimum duration in milliseconds (default 10)")] double minDurationMs = 10,
        [Description("Optional: filter by process name")] string? processName = null,
        [Description("Max results (default 50)")] int maxResults = 50)
    {
        var reader = GetReader();
        maxResults = Math.Clamp(maxResults, 1, 200);

        var results = new List<(int Index, PmlEvent Event)>();

        for (int i = 0; i < reader.EventCount; i++)
        {
            var evt = reader.ReadEvent(i);
            if (evt.DurationMs < minDurationMs) continue;

            reader.ResolveEvent(evt);
            if (processName != null && (evt.ProcessName == null || !evt.ProcessName.Contains(processName, StringComparison.OrdinalIgnoreCase)))
                continue;

            results.Add((i, evt));
        }

        results.Sort((a, b) => b.Event.DurationMs.CompareTo(a.Event.DurationMs));
        results = results.Take(maxResults).ToList();

        var sb = new StringBuilder();
        sb.AppendLine($"Slowest events (>= {minDurationMs} ms): {results.Count} found:");
        sb.AppendLine();

        foreach (var (idx, evt) in results)
        {
            sb.AppendLine($"  [{idx}] {evt.DurationMs:F3} ms | Seq:{evt.Sequence} {evt.Timestamp:HH:mm:ss.fff} {evt.ProcessName} ({evt.ProcessId}) {evt.OperationName} -> {evt.ResultName}");
        }

        return sb.ToString();
    }

    [McpServerTool(Name = "get_process_tree"), Description("Show the process tree (parent-child hierarchy) for all processes in the PML capture. Similar to Process Monitor's Process Tree view.")]
    public static string GetProcessTree(
        [Description("Optional: filter to show only the subtree rooted at this process name")] string? rootProcessName = null,
        [Description("Optional: filter to show only the subtree rooted at this PID")] uint? rootPid = null)
    {
        var reader = GetReader();
        var (roots, childrenByPid) = reader.BuildProcessTree();

        var sb = new StringBuilder();
        sb.AppendLine("Process Tree:");
        sb.AppendLine();

        if (rootProcessName != null || rootPid.HasValue)
        {
            // Find the specific root(s)
            var filtered = reader.Processes.AsEnumerable();
            if (rootProcessName != null)
                filtered = filtered.Where(p => p.ProcessName.Contains(rootProcessName, StringComparison.OrdinalIgnoreCase));
            if (rootPid.HasValue)
                filtered = filtered.Where(p => p.ProcessId == rootPid.Value);

            foreach (var root in filtered)
            {
                PrintProcessNode(sb, root, childrenByPid, 0);
            }
        }
        else
        {
            foreach (var root in roots)
            {
                PrintProcessNode(sb, root, childrenByPid, 0);
            }
        }

        return sb.ToString();
    }

    private static void PrintProcessNode(StringBuilder sb, PmlProcessRecord proc, Dictionary<uint, List<PmlProcessRecord>> childrenByPid, int depth)
    {
        var indent = new string(' ', depth * 2);
        var prefix = depth > 0 ? indent + "|- " : "";
        sb.AppendLine($"{prefix}{proc.ProcessName} ({proc.ProcessId})  {proc.Description}  {proc.ImagePath}  [{proc.UserName}]");

        if (childrenByPid.TryGetValue(proc.ProcessId, out var children))
        {
            foreach (var child in children.OrderBy(c => c.ProcessName))
            {
                PrintProcessNode(sb, child, childrenByPid, depth + 1);
            }
        }
    }

    private static void FormatEventLine(StringBuilder sb, int idx, PmlEvent evt, PmlReader reader)
    {
        var relTime = reader.GetRelativeTime(evt);
        sb.AppendLine($"  [{idx}] Seq:{evt.Sequence} {evt.Timestamp:HH:mm:ss.fff} +{relTime.TotalSeconds:F3}s TID:{evt.ThreadId} {evt.ProcessName ?? "?"} ({evt.ProcessId}) [{evt.Category}] {evt.OperationName} -> {evt.ResultName} ({evt.DurationMs:F1}ms)");
    }

    private static string Truncate(string s, int maxLen) =>
        s.Length <= maxLen ? s : s[..maxLen] + "...";
}
