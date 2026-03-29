using ProcMonMcp;

namespace ProcMonMcp.Tests;

public class PmlReaderValidationTests
{
    [Fact]
    public void Initialize_InvalidMagic_ThrowsInvalidDataException()
    {
        using var stream = PmlTestHelper.CreateInvalidMagicStream();
        using var reader = new PmlReader(stream);

        var ex = Assert.Throws<InvalidDataException>(() => reader.Initialize());
        Assert.Contains("Not a PML file", ex.Message);
        Assert.Contains("NOPE", ex.Message);
    }

    [Fact]
    public void Initialize_InvalidVersion_ThrowsInvalidDataException()
    {
        using var stream = PmlTestHelper.CreateInvalidVersionStream();
        using var reader = new PmlReader(stream);

        var ex = Assert.Throws<InvalidDataException>(() => reader.Initialize());
        Assert.Contains("Unsupported PML version", ex.Message);
        Assert.Contains("7", ex.Message);
    }

    [Fact]
    public void Header_BeforeInitialize_ThrowsInvalidOperationException()
    {
        using var stream = PmlTestHelper.CreatePmlStream();
        using var reader = new PmlReader(stream);

        Assert.Throws<InvalidOperationException>(() => _ = reader.Header);
    }

    [Fact]
    public void ReadEvent_BeforeInitialize_ThrowsInvalidOperationException()
    {
        using var stream = PmlTestHelper.CreatePmlStream(events: [new PmlTestEvent { Sequence = 1 }]);
        using var reader = new PmlReader(stream);

        Assert.Throws<InvalidOperationException>(() => reader.ReadEvent(0));
    }

    [Fact]
    public void GetProcessByIndex_BeforeInitialize_ThrowsInvalidOperationException()
    {
        using var stream = PmlTestHelper.CreatePmlStream();
        using var reader = new PmlReader(stream);

        Assert.Throws<InvalidOperationException>(() => reader.GetProcessByIndex(0));
    }

    [Fact]
    public void GetProcessByPid_BeforeInitialize_ThrowsInvalidOperationException()
    {
        using var stream = PmlTestHelper.CreatePmlStream();
        using var reader = new PmlReader(stream);

        Assert.Throws<InvalidOperationException>(() => reader.GetProcessByPid(1234));
    }
}

public class PmlReaderHeaderTests
{
    [Fact]
    public void Initialize_ValidPml_ReadsHeader()
    {
        using var stream = PmlTestHelper.CreatePmlStream(computerName: "MYPC");
        using var reader = new PmlReader(stream);

        reader.Initialize();

        Assert.Equal("PML_", reader.Header.Magic);
        Assert.Equal(9u, reader.Header.Version);
        Assert.Equal(1u, reader.Header.Architecture);
        Assert.Equal("x64", reader.Header.ArchitectureString);
        Assert.Equal("MYPC", reader.Header.ComputerName);
        Assert.Equal(22000u, reader.Header.WindowsBuild);
    }

    [Fact]
    public void Initialize_ZeroEvents_SetsEventCountToZero()
    {
        using var stream = PmlTestHelper.CreatePmlStream();
        using var reader = new PmlReader(stream);

        reader.Initialize();

        Assert.Equal(0u, reader.Header.EventCount);
        Assert.Equal(0, reader.EventCount);
    }
}

public class PmlReaderEventTests
{
    private static readonly DateTime TestTime = new(2025, 1, 15, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void ReadEvent_SingleEvent_ParsesCorrectly()
    {
        var events = new[]
        {
            new PmlTestEvent
            {
                ProcessIndex = 0,
                ThreadId = 42,
                EventClass = EventClass.FileSystem,
                Operation = FileSystemOperation.CreateFile,
                Sequence = 1,
                Duration100Ns = 50000, // 5ms
                Timestamp = TestTime,
                Result = 0
            }
        };
        var processes = new[]
        {
            new PmlTestProcess { ProcessIndex = 0, ProcessId = 1234, ParentProcessId = 0, NameIdx = 0 }
        };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Equal(1, reader.EventCount);
        var evt = reader.ReadEvent(0);
        Assert.Equal(EventClass.FileSystem, evt.EventClass);
        Assert.Equal(FileSystemOperation.CreateFile, evt.Operation);
        Assert.Equal(1u, evt.Sequence);
        Assert.Equal(42u, evt.ThreadId);
        Assert.Equal(0u, evt.Result);
        Assert.Equal(50000u, evt.Duration100Ns);
        Assert.Equal("CreateFile", evt.OperationName);
        Assert.Equal("SUCCESS", evt.ResultName);
    }

    [Fact]
    public void ReadEvent_InvalidIndex_ThrowsArgumentOutOfRange()
    {
        using var stream = PmlTestHelper.CreatePmlStream(events: [new PmlTestEvent { Sequence = 1 }]);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Throws<ArgumentOutOfRangeException>(() => reader.ReadEvent(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => reader.ReadEvent(1));
    }

    [Fact]
    public void ReadEvent_MultipleEvents_SequentialRead()
    {
        var events = new[]
        {
            new PmlTestEvent { Sequence = 1, EventClass = EventClass.FileSystem, Operation = FileSystemOperation.ReadFile, Timestamp = TestTime },
            new PmlTestEvent { Sequence = 2, EventClass = EventClass.Registry, Operation = RegistryOperation.RegQueryValue, Timestamp = TestTime.AddSeconds(1) },
            new PmlTestEvent { Sequence = 3, EventClass = EventClass.Network, Operation = NetworkOperation.Connect, Timestamp = TestTime.AddSeconds(2) },
        };

        using var stream = PmlTestHelper.CreatePmlStream(events: events);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Equal(3, reader.EventCount);

        var e0 = reader.ReadEvent(0);
        Assert.Equal(1u, e0.Sequence);
        Assert.Equal(EventClass.FileSystem, e0.EventClass);

        var e1 = reader.ReadEvent(1);
        Assert.Equal(2u, e1.Sequence);
        Assert.Equal(EventClass.Registry, e1.EventClass);

        var e2 = reader.ReadEvent(2);
        Assert.Equal(3u, e2.Sequence);
        Assert.Equal(EventClass.Network, e2.EventClass);
    }

    [Fact]
    public void EnumerateEvents_ReturnsCorrectRange()
    {
        var events = Enumerable.Range(1, 5).Select(i => new PmlTestEvent
        {
            Sequence = (uint)i,
            Timestamp = TestTime.AddSeconds(i)
        }).ToArray();

        using var stream = PmlTestHelper.CreatePmlStream(events: events);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var subset = reader.EnumerateEvents(1, 3).ToList();
        Assert.Equal(3, subset.Count);
        Assert.Equal(2u, subset[0].Sequence);
        Assert.Equal(3u, subset[1].Sequence);
        Assert.Equal(4u, subset[2].Sequence);
    }
}

public class PmlReaderProcessTests
{
    [Fact]
    public void Initialize_ReadsProcessRecords()
    {
        var strings = new[] { "notepad.exe", @"C:\Windows\notepad.exe", "TESTUSER", "Medium", "notepad.exe", "Microsoft", "1.0", "Notepad" };
        var processes = new[]
        {
            new PmlTestProcess
            {
                ProcessIndex = 0, ProcessId = 100, ParentProcessId = 4,
                NameIdx = 0, ImagePathIdx = 1, UserIdx = 2, IntegrityIdx = 3
            }
        };

        using var stream = PmlTestHelper.CreatePmlStream(processes: processes, strings: strings);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Single(reader.Processes);
        var proc = reader.Processes[0];
        Assert.Equal(100u, proc.ProcessId);
        Assert.Equal(4u, proc.ParentProcessId);
        Assert.Equal("notepad.exe", proc.ProcessName);
        Assert.Equal(@"C:\Windows\notepad.exe", proc.ImagePath);
        Assert.Equal("TESTUSER", proc.UserName);
        Assert.Equal("Medium", proc.IntegrityLevel);
    }

    [Fact]
    public void GetProcessByIndex_ReturnsCorrectProcess()
    {
        var processes = new[]
        {
            new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 },
            new PmlTestProcess { ProcessIndex = 1, ProcessId = 200 }
        };

        using var stream = PmlTestHelper.CreatePmlStream(processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var proc = reader.GetProcessByIndex(1);
        Assert.NotNull(proc);
        Assert.Equal(200u, proc.ProcessId);
    }

    [Fact]
    public void GetProcessByIndex_NotFound_ReturnsNull()
    {
        using var stream = PmlTestHelper.CreatePmlStream(processes: [new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 }]);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Null(reader.GetProcessByIndex(999));
    }

    [Fact]
    public void GetProcessByPid_ReturnsCorrectProcess()
    {
        var processes = new[]
        {
            new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 },
            new PmlTestProcess { ProcessIndex = 1, ProcessId = 200 }
        };

        using var stream = PmlTestHelper.CreatePmlStream(processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var proc = reader.GetProcessByPid(200);
        Assert.NotNull(proc);
        Assert.Equal(1u, proc.ProcessIndex);
    }

    [Fact]
    public void GetProcessByPid_NotFound_ReturnsNull()
    {
        using var stream = PmlTestHelper.CreatePmlStream(processes: [new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 }]);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        Assert.Null(reader.GetProcessByPid(999));
    }

    [Fact]
    public void ResolveEvent_PopulatesProcessFields()
    {
        var events = new[] { new PmlTestEvent { ProcessIndex = 0, Sequence = 1 } };
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 1234, NameIdx = 0 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var evt = reader.ReadEvent(0);
        Assert.Null(evt.ProcessName);
        Assert.Null(evt.ProcessId);

        reader.ResolveEvent(evt);
        Assert.Equal("test.exe", evt.ProcessName);
        Assert.Equal(1234u, evt.ProcessId);
    }
}

public class PmlReaderSearchTests
{
    private static readonly DateTime TestTime = new(2025, 1, 15, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void SearchEvents_FilterByEventClass()
    {
        var events = new[]
        {
            new PmlTestEvent { Sequence = 1, EventClass = EventClass.FileSystem, Timestamp = TestTime },
            new PmlTestEvent { Sequence = 2, EventClass = EventClass.Registry, Timestamp = TestTime.AddSeconds(1) },
            new PmlTestEvent { Sequence = 3, EventClass = EventClass.FileSystem, Timestamp = TestTime.AddSeconds(2) },
        };
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var results = reader.SearchEvents(eventClass: EventClass.Registry);
        Assert.Single(results);
        Assert.Equal(2u, results[0].Event.Sequence);
    }

    [Fact]
    public void SearchEvents_FilterByResult()
    {
        var events = new[]
        {
            new PmlTestEvent { Sequence = 1, Result = 0, Timestamp = TestTime },
            new PmlTestEvent { Sequence = 2, Result = 0xC0000022, Timestamp = TestTime.AddSeconds(1) }, // ACCESS_DENIED
            new PmlTestEvent { Sequence = 3, Result = 0, Timestamp = TestTime.AddSeconds(2) },
        };
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var results = reader.SearchEvents(resultName: "ACCESS_DENIED");
        Assert.Single(results);
        Assert.Equal(2u, results[0].Event.Sequence);
    }

    [Fact]
    public void SearchEvents_MaxResults_Limits()
    {
        var events = Enumerable.Range(1, 10).Select(i => new PmlTestEvent
        {
            Sequence = (uint)i,
            Timestamp = TestTime.AddSeconds(i)
        }).ToArray();
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var results = reader.SearchEvents(maxResults: 3);
        Assert.Equal(3, results.Count);
    }

    [Fact]
    public void SearchEvents_StartIndex_SkipsEarlierEvents()
    {
        var events = Enumerable.Range(1, 5).Select(i => new PmlTestEvent
        {
            Sequence = (uint)i,
            Timestamp = TestTime.AddSeconds(i)
        }).ToArray();
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var results = reader.SearchEvents(startIndex: 3);
        Assert.Equal(2, results.Count);
        Assert.Equal(4u, results[0].Event.Sequence);
    }

    [Fact]
    public void SearchEvents_FilterByMinDuration()
    {
        var events = new[]
        {
            new PmlTestEvent { Sequence = 1, Duration100Ns = 10000, Timestamp = TestTime }, // 1ms
            new PmlTestEvent { Sequence = 2, Duration100Ns = 500000, Timestamp = TestTime.AddSeconds(1) }, // 50ms
            new PmlTestEvent { Sequence = 3, Duration100Ns = 5000, Timestamp = TestTime.AddSeconds(2) }, // 0.5ms
        };
        var processes = new[] { new PmlTestProcess { ProcessIndex = 0, ProcessId = 100 } };

        using var stream = PmlTestHelper.CreatePmlStream(events: events, processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var results = reader.SearchEvents(minDurationMs: 10);
        Assert.Single(results);
        Assert.Equal(2u, results[0].Event.Sequence);
    }
}

public class PmlReaderProcessTreeTests
{
    [Fact]
    public void BuildProcessTree_IdentifiesRoots()
    {
        var processes = new[]
        {
            new PmlTestProcess { ProcessIndex = 0, ProcessId = 4, ParentProcessId = 0 },      // root: System
            new PmlTestProcess { ProcessIndex = 1, ProcessId = 100, ParentProcessId = 4 },     // child of System
            new PmlTestProcess { ProcessIndex = 2, ProcessId = 200, ParentProcessId = 100 },   // grandchild
            new PmlTestProcess { ProcessIndex = 3, ProcessId = 300, ParentProcessId = 9999 },  // orphan (parent not in capture)
        };

        using var stream = PmlTestHelper.CreatePmlStream(processes: processes);
        using var reader = new PmlReader(stream);
        reader.Initialize();

        var (roots, childrenByPid) = reader.BuildProcessTree();

        // System (ppid=0) and orphan (ppid=9999 not in set) should be roots
        Assert.Equal(2, roots.Count);
        Assert.Contains(roots, r => r.ProcessId == 4);
        Assert.Contains(roots, r => r.ProcessId == 300);

        // System has one child
        Assert.True(childrenByPid.ContainsKey(4));
        Assert.Single(childrenByPid[4]);
        Assert.Equal(100u, childrenByPid[4][0].ProcessId);

        // PID 100 has one child
        Assert.True(childrenByPid.ContainsKey(100));
        Assert.Single(childrenByPid[100]);
        Assert.Equal(200u, childrenByPid[100][0].ProcessId);
    }
}

public class PmlReaderResolveResultNameTests
{
    [Theory]
    [InlineData("SUCCESS", 0x00000000u)]
    [InlineData("NAME_NOT_FOUND", 0xC0000034u)]
    [InlineData("ACCESS_DENIED", 0xC0000022u)]
    [InlineData("PATH_NOT_FOUND", 0xC000003Au)]
    [InlineData("SHARING_VIOLATION", 0xC0000043u)]
    [InlineData("REPARSE", 0x00000104u)]
    [InlineData("PENDING", 0x00000103u)]
    public void ResolveResultName_KnownNames_ReturnsCode(string name, uint expected)
    {
        Assert.Equal(expected, PmlReader.ResolveResultName(name));
    }

    [Fact]
    public void ResolveResultName_HexString_ParsesCorrectly()
    {
        Assert.Equal(0xC0000022u, PmlReader.ResolveResultName("0xC0000022"));
    }

    [Fact]
    public void ResolveResultName_Unknown_ReturnsNull()
    {
        Assert.Null(PmlReader.ResolveResultName("SOME_RANDOM_STATUS"));
    }

    [Fact]
    public void ResolveResultName_CaseInsensitive()
    {
        Assert.Equal(0u, PmlReader.ResolveResultName("success"));
        Assert.Equal(0xC0000022u, PmlReader.ResolveResultName("access_denied"));
    }
}

public class PmlEventPropertyTests
{
    [Fact]
    public void DurationMs_ConvertsCorrectly()
    {
        var evt = new PmlEvent
        {
            Duration100Ns = 100000, // 10ms
            Timestamp = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        };
        Assert.Equal(10.0, evt.DurationMs);
    }

    [Fact]
    public void DurationSeconds_ConvertsCorrectly()
    {
        var evt = new PmlEvent
        {
            Duration100Ns = 10_000_000, // 1 second
            Timestamp = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        };
        Assert.Equal(1.0, evt.DurationSeconds);
    }

    [Fact]
    public void CompletionTime_AddsDuration()
    {
        var start = new DateTime(2025, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        var evt = new PmlEvent
        {
            Duration100Ns = 50_000_000, // 5 seconds
            Timestamp = start
        };
        Assert.Equal(start.AddSeconds(5), evt.CompletionTime);
    }

    [Fact]
    public void OperationName_DispatchesCorrectly()
    {
        Assert.Equal("CreateFile", new PmlEvent { EventClass = EventClass.FileSystem, Operation = FileSystemOperation.CreateFile, Timestamp = DateTime.UtcNow }.OperationName);
        Assert.Equal("RegOpenKey", new PmlEvent { EventClass = EventClass.Registry, Operation = RegistryOperation.RegOpenKey, Timestamp = DateTime.UtcNow }.OperationName);
        Assert.Equal("Connect", new PmlEvent { EventClass = EventClass.Network, Operation = NetworkOperation.Connect, Timestamp = DateTime.UtcNow }.OperationName);
        Assert.Equal("Process Create", new PmlEvent { EventClass = EventClass.Process, Operation = ProcessOperation.ProcessCreate, Timestamp = DateTime.UtcNow }.OperationName);
    }

    [Fact]
    public void Category_ReturnsExpectedValues()
    {
        Assert.Equal("Read/Write", new PmlEvent { EventClass = EventClass.FileSystem, Operation = FileSystemOperation.CreateFile, Timestamp = DateTime.UtcNow }.Category);
        Assert.Equal("Read", new PmlEvent { EventClass = EventClass.FileSystem, Operation = FileSystemOperation.ReadFile, Timestamp = DateTime.UtcNow }.Category);
        Assert.Equal("Registry Key", new PmlEvent { EventClass = EventClass.Registry, Operation = RegistryOperation.RegOpenKey, Timestamp = DateTime.UtcNow }.Category);
        Assert.Equal("Registry Value", new PmlEvent { EventClass = EventClass.Registry, Operation = RegistryOperation.RegQueryValue, Timestamp = DateTime.UtcNow }.Category);
        Assert.Equal("Network", new PmlEvent { EventClass = EventClass.Network, Operation = NetworkOperation.Send, Timestamp = DateTime.UtcNow }.Category);
        Assert.Equal("Process", new PmlEvent { EventClass = EventClass.Process, Operation = ProcessOperation.ProcessCreate, Timestamp = DateTime.UtcNow }.Category);
    }

    [Fact]
    public void ResultName_DelegatesToNtStatus()
    {
        var evt = new PmlEvent { Result = 0xC0000022, Timestamp = DateTime.UtcNow };
        Assert.Equal("ACCESS_DENIED", evt.ResultName);
    }
}

public class PmlStackFrameTests
{
    [Fact]
    public void IsKernel_HighAddress_ReturnsTrue()
    {
        var frame = new PmlStackFrame { Address = 0xFFFFF80012345678 };
        Assert.True(frame.IsKernel);
        Assert.Equal("K", frame.FrameType);
    }

    [Fact]
    public void IsKernel_LowAddress_ReturnsFalse()
    {
        var frame = new PmlStackFrame { Address = 0x00007FF812345678 };
        Assert.False(frame.IsKernel);
        Assert.Equal("U", frame.FrameType);
    }
}
