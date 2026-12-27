<#
Build the archives in tests/fixtures/formats/ with the tools that come with
Windows: makecab (CAB), bsdtar (TAR.Z, old CPIO and TAR) and IMAPI2FS
(UDF images). Everything else is put together by tests/formats.rs itself.

    powershell -ExecutionPolicy Bypass -File tools\make-format-fixtures.ps1

The contents must match `tree()` in tests/formats.rs.
#>
$ErrorActionPreference = 'Stop'
$out = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\tests\fixtures\formats'))
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("sz-fixtures-" + [Guid]::NewGuid())
$src = Join-Path $tmp 'src'
New-Item -ItemType Directory -Force $out, "$src\docs\deep" | Out-Null

$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText("$src\hello.txt", "hello from superzip`n", $utf8)
[IO.File]::WriteAllText("$src\docs\numbers.txt", ((0..1499 | ForEach-Object { "$($_ * $_ % 977) " }) -join ''), $utf8)
[IO.File]::WriteAllBytes("$src\docs\empty.dat", [byte[]]@())
$noise = New-Object byte[] 3000
[uint32]$x = 1
for ($i = 0; $i -lt $noise.Length; $i++) {
    $x = [uint32](([uint64]$x * 1103515245 + 12345) -band 0xffffffffL)
    $noise[$i] = [byte](($x -shr 16) -band 0xff)
}
[IO.File]::WriteAllBytes("$src\docs\deep\noise.bin", $noise)

# CAB: every compression type, and a set of two folders in one cabinet.
foreach ($kind in 'MSZIP', 'LZX:21', 'NONE') {
    $name = ($kind -split ':')[0].ToLower()
    $ddf = @('.OPTION EXPLICIT', ".Set CabinetNameTemplate=$name.cab", ".Set DiskDirectoryTemplate=$tmp\cab",
        '.Set MaxDiskSize=0', '.Set Cabinet=ON', '.Set RptFileName=nul', '.Set InfFileName=nul')
    if ($kind -eq 'NONE') { $ddf += '.Set Compress=OFF' } else {
        $ddf += '.Set Compress=ON', ".Set CompressionType=$name"
        if ($name -eq 'lzx') { $ddf += '.Set CompressionMemory=21' }
    }
    $ddf += "`"$src\hello.txt`" `"hello.txt`"", "`"$src\docs\numbers.txt`" `"docs\numbers.txt`"", '.New Folder',
        "`"$src\docs\empty.dat`" `"docs\empty.dat`"", "`"$src\docs\deep\noise.bin`" `"docs\deep\noise.bin`""
    $file = "$tmp\$name.ddf"
    [IO.File]::WriteAllLines($file, $ddf)
    makecab /F $file | Out-Null
    if ($LASTEXITCODE) { throw "makecab failed for $kind" }
    Copy-Item "$tmp\cab\$name.cab" "$out\$name.cab"
}

$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
& $tar -c --compress -f "$out\compress.tar.Z" -C $src hello.txt docs
& $tar -c --format bin -f "$out\old.cpio" -C $src hello.txt docs
& $tar -c --format v7tar -f "$tmp\v7.tar" -C $src hello.txt docs

function Save-Gzip($from, $to) {
    $in = [IO.File]::OpenRead($from)
    $gz = New-Object IO.Compression.GZipStream ([IO.File]::Create($to)), ([IO.Compression.CompressionLevel]::Optimal)
    $in.CopyTo($gz); $gz.Dispose(); $in.Dispose()
}
Save-Gzip "$tmp\v7.tar" "$out\v7.tar.gz"

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class ImageFile {
    public static void Save(object o, string path) {
        var s = (IStream)o; var b = new byte[65536]; IntPtr p = Marshal.AllocHGlobal(4);
        using (var f = File.Create(path)) for (;;) {
            s.Read(b, b.Length, p); int n = Marshal.ReadInt32(p); if (n <= 0) break; f.Write(b, 0, n);
        }
        Marshal.FreeHGlobal(p);
    }
}
'@
foreach ($rev in 0x102, 0x250) {
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $image.FileSystemsToCreate = 4   # UDF only
    $image.UDFRevision = $rev
    $image.VolumeName = 'SZTEST'
    $image.FreeMediaBlocks = 0
    $image.Root.AddTree($src, $false)
    $iso = '{0}\udf{1:x}.iso' -f $tmp, $rev
    [ImageFile]::Save($image.CreateResultImage().ImageStream, $iso)
    Save-Gzip $iso ('{0}\udf{1:x}.iso.gz' -f $out, $rev)
}

Remove-Item -Recurse -Force $tmp
Get-ChildItem $out | Select-Object Name, Length
