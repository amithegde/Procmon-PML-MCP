using System.Text;
using ProcMonMcp;

namespace ProcMonMcp.Tests;

/// <summary>
/// Builds minimal synthetic PML v9 binary streams for testing.
/// </summary>
internal static class PmlTestHelper
{
    // Header layout constants matching PmlReader
    private const int HeaderSize = 0x3A8;
    private const int EventCountOffset = 0x234;
    private const int OffsetsStart = 0x240;
    private const int WindowsBuildOffset = 0x27C;
    private const int HostInfoOffset = 0x3A0;

    /// <summary>
    /// Creates a minimal valid PML v9 stream with the given events and processes.
    /// </summary>
    public static MemoryStream CreatePmlStream(
        PmlTestEvent[]? events = null,
        PmlTestProcess[]? processes = null,
        string[]? strings = null,
        string computerName = "TESTPC",
        string systemRoot = @"C:\Windows")
    {
        events ??= [];
        processes ??= [];
        strings ??= ["test.exe", @"C:\test.exe", "TestUser", "Medium", "", "", "", ""];

        var ms = new MemoryStream();
        var w = new BinaryWriter(ms, Encoding.Unicode);

        // --- Header (936 bytes / 0x3A8) ---
        // Magic (4 bytes ASCII)
        w.Write(Encoding.ASCII.GetBytes("PML_"));
        // Version (uint32)
        w.Write((uint)9);
        // Architecture (uint32): 1 = x64
        w.Write((uint)1);

        // Computer name (32 bytes, UTF-16)
        WriteFixedUnicodeString(w, computerName, 32);

        // System root (520 bytes, UTF-16)
        WriteFixedUnicodeString(w, systemRoot, 520);

        // We need to write placeholder data up to the event count offset
        var currentPos = (int)ms.Position;
        w.Write(new byte[EventCountOffset - currentPos]);

        // Event count at 0x234
        w.Write((uint)events.Length);

        // Padding to 0x240
        currentPos = (int)ms.Position;
        w.Write(new byte[OffsetsStart - currentPos]);

        // We'll compute actual offsets after writing everything
        // For now, write placeholders for:
        //   eventsOffset (int64)
        //   eventOffsetTableOffset (int64)
        //   processRecordsOffset (int64)
        //   stringTableOffset (int64)
        //   iconSectionOffset (int64)
        long eventsOffsetPos = ms.Position;
        w.Write((long)0); // eventsOffset - placeholder
        long eventOffsetTableOffsetPos = ms.Position;
        w.Write((long)0); // eventOffsetTableOffset - placeholder
        long processRecordsOffsetPos = ms.Position;
        w.Write((long)0); // processRecordsOffset - placeholder
        long stringTableOffsetPos = ms.Position;
        w.Write((long)0); // stringTableOffset - placeholder
        w.Write((long)0); // iconSectionOffset - placeholder

        // Padding to Windows build offset
        currentPos = (int)ms.Position;
        w.Write(new byte[WindowsBuildOffset - currentPos]);
        w.Write((uint)22000); // Windows build

        // Padding to HostInfoOffset position (0x3A0)
        currentPos = (int)ms.Position;
        w.Write(new byte[HostInfoOffset - currentPos]);
        w.Write((long)0); // host info offset

        // Pad to full header size
        currentPos = (int)ms.Position;
        if (currentPos < HeaderSize)
            w.Write(new byte[HeaderSize - currentPos]);

        // --- Events ---
        long eventsStart = ms.Position;
        var eventFileOffsets = new long[events.Length];

        for (int i = 0; i < events.Length; i++)
        {
            eventFileOffsets[i] = ms.Position;
            WriteEvent(w, events[i]);
        }

        // --- Event Offset Table (5 bytes per entry: uint32 offset + byte flag) ---
        long eventOffsetTableStart = ms.Position;
        for (int i = 0; i < events.Length; i++)
        {
            w.Write((uint)eventFileOffsets[i]);
            w.Write((byte)0); // flag
        }

        // --- Process Records ---
        long processRecordsStart = ms.Position;
        WriteProcessRecords(w, processes, processRecordsStart);

        // --- String Table ---
        long stringTableStart = ms.Position;
        WriteStringTable(w, strings);

        // --- Patch header offsets ---
        ms.Position = eventsOffsetPos;
        w.Write(eventsStart);
        ms.Position = eventOffsetTableOffsetPos;
        w.Write(eventOffsetTableStart);
        ms.Position = processRecordsOffsetPos;
        w.Write(processRecordsStart);
        ms.Position = stringTableOffsetPos;
        w.Write(stringTableStart);

        ms.Position = 0;
        return ms;
    }

    /// <summary>
    /// Creates a stream with invalid magic bytes for testing validation.
    /// </summary>
    public static MemoryStream CreateInvalidMagicStream()
    {
        var ms = new MemoryStream(new byte[HeaderSize]);
        ms.Position = 0;
        var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("NOPE"));
        w.Write((uint)9);
        ms.Position = 0;
        return ms;
    }

    /// <summary>
    /// Creates a stream with valid magic but wrong version.
    /// </summary>
    public static MemoryStream CreateInvalidVersionStream()
    {
        var ms = new MemoryStream(new byte[HeaderSize]);
        ms.Position = 0;
        var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("PML_"));
        w.Write((uint)7); // wrong version
        ms.Position = 0;
        return ms;
    }

    private static void WriteEvent(BinaryWriter w, PmlTestEvent evt)
    {
        w.Write(evt.ProcessIndex);    // uint32
        w.Write(evt.ThreadId);        // uint32
        w.Write((uint)evt.EventClass); // uint32
        w.Write(evt.Operation);       // uint32
        w.Write(evt.Sequence);        // uint32
        w.Write((uint)0);             // context/flags
        w.Write(evt.Duration100Ns);   // uint32 duration
        w.Write(evt.Timestamp.ToFileTimeUtc()); // int64 timestamp
        w.Write(evt.Result);          // uint32
        w.Write(evt.StackDepth);      // uint16
        w.Write((ushort)0);           // padding
        w.Write((uint)0);             // detail size
        w.Write((uint)0);             // extra data offset
        // No stack frames (stackDepth = 0), no detail bytes
    }

    private static void WriteProcessRecords(BinaryWriter w, PmlTestProcess[] processes, long sectionStart)
    {
        // Count
        w.Write((uint)processes.Length);

        // Process indices array
        for (int i = 0; i < processes.Length; i++)
            w.Write(processes[i].ProcessIndex);

        // Record offset array (relative to section start) - we'll patch these
        long offsetArrayPos = w.BaseStream.Position;
        for (int i = 0; i < processes.Length; i++)
            w.Write((uint)0); // placeholder

        // Write each record and patch offsets
        var recordOffsets = new uint[processes.Length];
        for (int i = 0; i < processes.Length; i++)
        {
            recordOffsets[i] = (uint)(w.BaseStream.Position - sectionStart);
            WriteSingleProcessRecord(w, processes[i]);
        }

        // Patch offsets
        long endPos = w.BaseStream.Position;
        w.BaseStream.Position = offsetArrayPos;
        for (int i = 0; i < processes.Length; i++)
            w.Write(recordOffsets[i]);
        w.BaseStream.Position = endPos;
    }

    private static void WriteSingleProcessRecord(BinaryWriter w, PmlTestProcess proc)
    {
        // +0x00
        w.Write(proc.ProcessIndex);    // processIndex
        w.Write(proc.ProcessId);       // pid
        w.Write(proc.ParentProcessId); // ppid
        w.Write((uint)0);             // authId
        // +0x10
        w.Write((uint)0);             // sessionId
        w.Write((uint)0);             // reserved
        w.Write(proc.Is64Bit ? (uint)1 : (uint)0);
        w.Write((uint)0);             // unknown
        // +0x20
        w.Write(proc.StartTime.ToFileTimeUtc()); // start time FILETIME
        w.Write(new byte[12]);        // reserved
        w.Write((uint)0);             // unknown
        // +0x38: 8 string indices
        w.Write(proc.IntegrityIdx);   // integrity
        w.Write(proc.UserIdx);        // user
        w.Write(proc.NameIdx);        // name
        w.Write(proc.ImagePathIdx);   // image path
        w.Write(proc.CmdLineIdx);     // command line
        w.Write(proc.CompanyIdx);     // company
        w.Write(proc.VersionIdx);     // version
        w.Write(proc.DescIdx);        // description
        // +0x58
        w.Write((uint)0);             // virtualized
        w.Write((uint)0);             // field2
        w.Write((uint)0);             // field3
        w.Write((uint)0);             // field4
        // +0x68
        w.Write((uint)0);             // module count = 0
    }

    private static void WriteStringTable(BinaryWriter w, string[] strings)
    {
        long tableStart = w.BaseStream.Position;

        // Count
        w.Write((uint)strings.Length);

        // Offset array (relative to table start) - write placeholders
        long offsetArrayPos = w.BaseStream.Position;
        for (int i = 0; i < strings.Length; i++)
            w.Write((uint)0);

        // Write each string and record offsets
        var offsets = new uint[strings.Length];
        for (int i = 0; i < strings.Length; i++)
        {
            offsets[i] = (uint)(w.BaseStream.Position - tableStart);
            var bytes = Encoding.Unicode.GetBytes(strings[i]);
            w.Write((uint)bytes.Length);
            w.Write(bytes);
        }

        // Patch offsets
        long endPos = w.BaseStream.Position;
        w.BaseStream.Position = offsetArrayPos;
        for (int i = 0; i < strings.Length; i++)
            w.Write(offsets[i]);
        w.BaseStream.Position = endPos;
    }

    private static void WriteFixedUnicodeString(BinaryWriter w, string s, int totalBytes)
    {
        var bytes = Encoding.Unicode.GetBytes(s);
        var buffer = new byte[totalBytes];
        Array.Copy(bytes, buffer, Math.Min(bytes.Length, totalBytes));
        w.Write(buffer);
    }
}

internal class PmlTestEvent
{
    public uint ProcessIndex { get; init; }
    public uint ThreadId { get; init; } = 1;
    public EventClass EventClass { get; init; }
    public uint Operation { get; init; }
    public uint Sequence { get; init; } = 1;
    public uint Duration100Ns { get; init; }
    public DateTime Timestamp { get; init; } = new DateTime(2025, 1, 15, 10, 0, 0, DateTimeKind.Utc);
    public uint Result { get; init; }
    public ushort StackDepth { get; init; }
}

internal class PmlTestProcess
{
    public uint ProcessIndex { get; init; }
    public uint ProcessId { get; init; }
    public uint ParentProcessId { get; init; }
    public bool Is64Bit { get; init; } = true;
    public DateTime StartTime { get; init; } = new DateTime(2025, 1, 15, 10, 0, 0, DateTimeKind.Utc);
    // String table indices
    public uint NameIdx { get; init; }
    public uint ImagePathIdx { get; init; } = 1;
    public uint UserIdx { get; init; } = 2;
    public uint IntegrityIdx { get; init; } = 3;
    public uint CmdLineIdx { get; init; } = 4;
    public uint CompanyIdx { get; init; } = 5;
    public uint VersionIdx { get; init; } = 6;
    public uint DescIdx { get; init; } = 7;
}
