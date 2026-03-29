using ProcMonMcp;

namespace ProcMonMcp.Tests;

public class NtStatusTests
{
    [Theory]
    [InlineData(0x00000000u, "SUCCESS")]
    [InlineData(0x00000103u, "PENDING")]
    [InlineData(0x00000104u, "REPARSE")]
    [InlineData(0xC0000022u, "ACCESS_DENIED")]
    [InlineData(0xC0000034u, "NAME_NOT_FOUND")]
    [InlineData(0xC000003Au, "PATH_NOT_FOUND")]
    [InlineData(0xC0000043u, "SHARING_VIOLATION")]
    [InlineData(0x80000005u, "BUFFER_OVERFLOW")]
    [InlineData(0x80000006u, "NO_MORE_FILES")]
    [InlineData(0xC0000011u, "END_OF_FILE")]
    public void GetName_KnownStatus_ReturnsName(uint status, string expected)
    {
        Assert.Equal(expected, NtStatus.GetName(status));
    }

    [Fact]
    public void GetName_UnknownStatus_ReturnsHex()
    {
        var result = NtStatus.GetName(0xDEADBEEF);
        Assert.Equal("0xDEADBEEF", result);
    }
}

public class RegistryOperationTests
{
    [Theory]
    [InlineData(RegistryOperation.RegOpenKey, "RegOpenKey")]
    [InlineData(RegistryOperation.RegCreateKey, "RegCreateKey")]
    [InlineData(RegistryOperation.RegCloseKey, "RegCloseKey")]
    [InlineData(RegistryOperation.RegQueryValue, "RegQueryValue")]
    [InlineData(RegistryOperation.RegSetValue, "RegSetValue")]
    [InlineData(RegistryOperation.RegDeleteKey, "RegDeleteKey")]
    [InlineData(RegistryOperation.RegEnumKey, "RegEnumKey")]
    [InlineData(RegistryOperation.RegQueryKeySecurity, "RegQueryKeySecurity")]
    public void GetName_KnownOps_ReturnsName(uint op, string expected)
    {
        Assert.Equal(expected, RegistryOperation.GetName(op));
    }

    [Fact]
    public void GetName_UnknownOp_ReturnsFallback()
    {
        Assert.StartsWith("RegUnknown(", RegistryOperation.GetName(999));
    }
}

public class FileSystemOperationTests
{
    [Theory]
    [InlineData(FileSystemOperation.CreateFile, "CreateFile")]
    [InlineData(FileSystemOperation.ReadFile, "ReadFile")]
    [InlineData(FileSystemOperation.WriteFile, "WriteFile")]
    [InlineData(FileSystemOperation.CloseFile, "CloseFile")]
    [InlineData(FileSystemOperation.QueryInformationFile, "QueryInformationFile")]
    [InlineData(FileSystemOperation.DeviceIoControl, "DeviceIoControl")]
    public void GetName_KnownOps_ReturnsName(uint op, string expected)
    {
        Assert.Equal(expected, FileSystemOperation.GetName(op));
    }

    [Fact]
    public void GetName_UnknownOp_ReturnsFallback()
    {
        Assert.StartsWith("FsUnknown(", FileSystemOperation.GetName(999));
    }
}

public class NetworkOperationTests
{
    [Theory]
    [InlineData(NetworkOperation.Send, "Send")]
    [InlineData(NetworkOperation.Receive, "Receive")]
    [InlineData(NetworkOperation.Connect, "Connect")]
    [InlineData(NetworkOperation.Disconnect, "Disconnect")]
    public void GetName_KnownOps_ReturnsName(uint op, string expected)
    {
        Assert.Equal(expected, NetworkOperation.GetName(op));
    }
}

public class ProcessOperationTests
{
    [Theory]
    [InlineData(ProcessOperation.ProcessCreate, "Process Create")]
    [InlineData(ProcessOperation.ProcessExit, "Process Exit")]
    [InlineData(ProcessOperation.ThreadCreate, "Thread Create")]
    [InlineData(ProcessOperation.LoadImage, "Load Image")]
    public void GetName_KnownOps_ReturnsName(uint op, string expected)
    {
        Assert.Equal(expected, ProcessOperation.GetName(op));
    }
}

public class EventClassTests
{
    [Fact]
    public void EventClass_ValuesMatchSpec()
    {
        Assert.Equal(0u, (uint)EventClass.Process);
        Assert.Equal(1u, (uint)EventClass.FileSystem);
        Assert.Equal(2u, (uint)EventClass.Registry);
        Assert.Equal(3u, (uint)EventClass.Network);
        Assert.Equal(4u, (uint)EventClass.Profiling);
    }
}
