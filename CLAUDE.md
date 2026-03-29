# CLAUDE.md

## Project

C# MCP server for parsing and querying Process Monitor `.PML` log files. Uses the official `ModelContextProtocol` NuGet package (v1.2.0) with stdio transport.

## Build & Run

```bash
dotnet build ./src
dotnet run --project ./src   # starts MCP server on stdio
```

## Architecture

- `Program.cs` — MCP server entry point (generic host + stdio transport)
- `PmlReader.cs` — Binary parser for PML v9 format (header, events, processes, strings, modules, stack traces, detail parsing)
- `PmlTools.cs` — MCP tool definitions (`[McpServerToolType]` / `[McpServerTool]`), static `PmlReader` instance shared across calls
- `PmlTypes.cs` — Data types: `PmlHeader`, `PmlEvent`, `PmlEventDetail`, `PmlProcessRecord`, `PmlModule`, `PmlStackFrame`, `PmlStackTrace`
- `PmlEnums.cs` — Event class, operation, and NTSTATUS enums/helpers

## PML format notes

- Magic: `PML_`, version 9, header is 936 bytes (0x3A8)
- Event classes: 0=Process, 1=FileSystem, 2=Registry, 3=Network, 4=Profiling
- Event header: 52 bytes, then `stack_depth * 8` bytes of stack frames, then `detail_size` bytes of operation-specific detail
- Event offset table: 5 bytes per entry (4-byte offset + 1 flag byte)
- Process records: 108-byte header (includes 8 string indices at +0x38, virtualized flag at +0x58, module count at +0x68), then 64-byte module records
- Module record (64 bytes): base address at +8, size at +16, 4 string indices at +20, PE timestamp at +36
- String table: count + uint32 offset array + UTF-16LE string entries (length-prefixed)
- Registry detail: flags(4) + info(4) + subtype(4) + ASCII path; extra data has reg type + length + value data
- Stack frames: 8-byte addresses; kernel frames have address >= 0xFFFF800000000000

## Conventions

- All logging goes to stderr (stdout is MCP transport)
- Tools return plain text, not JSON
- `load_pml` must be called before any other tool
- Search tools support pagination via `startIndex` and `maxResults`
