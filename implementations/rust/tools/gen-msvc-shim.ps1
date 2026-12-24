# Developer helper: generate COFF import library shims from Windows system DLLs
# using rust-lld bundled with rustc (for hosts without Visual Studio Build Tools).

param(
    [string]$OutDir = "target/msvc-shim"
)

$lld = "C:\Users\dell\.rustup\toolchains\stable-x86_64-pc-windows-msvc\lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe"
$boot = Join-Path $OutDir "bootstrap"
New-Item -ItemType Directory -Force -Path $OutDir, $boot | Out-Null

function Get-RvaOffset([byte[]]$b, [int]$sections, [int]$numSections, [uint32]$rva) {
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $sections + $i * 40
        $vsize = [BitConverter]::ToUInt32($b, $s + 8)
        $vaddr = [BitConverter]::ToUInt32($b, $s + 12)
        $rawSize = [BitConverter]::ToUInt32($b, $s + 16)
        $rawPtr = [BitConverter]::ToUInt32($b, $s + 20)
        $span = [Math]::Max($vsize, $rawSize)
        if ($rva -ge $vaddr -and $rva -lt ($vaddr + $span)) {
            return [int]($rawPtr + ($rva - $vaddr))
        }
    }
    throw "RVA 0x$($rva.ToString('x')) not mapped"
}

function Get-ExportNames([string]$dllPath) {
    $b = [IO.File]::ReadAllBytes($dllPath)
    $pe = [int][BitConverter]::ToUInt32($b, 0x3c)
    $coff = $pe + 4
    $numSections = [int][BitConverter]::ToUInt16($b, $coff + 2)
    $sizeOpt = [int][BitConverter]::ToUInt16($b, $coff + 16)
    $opt = $coff + 20
    $magic = [BitConverter]::ToUInt16($b, $opt)
    $dd = $opt + $(if ($magic -eq 0x20b) { 112 } else { 96 })
    $expRva = [BitConverter]::ToUInt32($b, $dd)
    $sections = $opt + $sizeOpt
    $exp = Get-RvaOffset $b $sections $numSections $expRva
    $numNames = [int][BitConverter]::ToUInt32($b, $exp + 24)
    $namesOff = Get-RvaOffset $b $sections $numSections ([BitConverter]::ToUInt32($b, $exp + 32))
    $names = @()
    for ($i = 0; $i -lt $numNames; $i++) {
        $p = Get-RvaOffset $b $sections $numSections ([BitConverter]::ToUInt32($b, $namesOff + $i * 4))
        $end = $p
        while ($end -lt $b.Length -and $b[$end] -ne 0) { $end++ }
        $name = [Text.Encoding]::ASCII.GetString($b, $p, $end - $p)
        if ($name -match '^[A-Za-z0-9_?@$.]+$') { $names += $name }
    }
    return $names
}

$dlls = @(
    "kernel32.dll", "ntdll.dll", "userenv.dll", "ws2_32.dll",
    "dbghelp.dll", "ucrtbase.dll", "vcruntime140.dll"
)

foreach ($dll in $dlls) {
    $src = "C:\Windows\System32\$dll"
    $names = Get-ExportNames $src
    $def = Join-Path $boot ($dll -replace '\.dll$', '.def')
    $lines = @("LIBRARY $($dll -replace '\.dll$', '')", "EXPORTS")
    $lines += $names
    [IO.File]::WriteAllLines($def, $lines)
    $stubDll = Join-Path $boot $dll
    $lib = Join-Path $OutDir ($dll -replace '\.dll$', '.lib')
    & $lld /DLL /NOENTRY /MACHINE:X64 /NODEFAULTLIB "/DEF:$def" "/OUT:$stubDll" "/IMPLIB:$lib" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "lld failed for $dll" }
    Write-Output "generated $lib ($($names.Count) exports)"
}

# MSVC's synchronization.lib is an empty placeholder on Windows 8+.
$emptyDef = Join-Path $boot "empty.def"
[IO.File]::WriteAllLines($emptyDef, @("LIBRARY synchronization", "EXPORTS"))
& $lld /DLL /NOENTRY /MACHINE:X64 /NODEFAULTLIB "/DEF:$emptyDef" `
    "/OUT:$(Join-Path $boot 'synchronization.dll')" `
    "/IMPLIB:$(Join-Path $OutDir 'synchronization.lib')" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "lld failed for synchronization.lib" }

Copy-Item (Join-Path $OutDir "ucrtbase.lib") (Join-Path $OutDir "msvcrt.lib") -Force
Copy-Item (Join-Path $OutDir "ucrtbase.lib") (Join-Path $OutDir "libucrt.lib") -Force
Copy-Item (Join-Path $OutDir "vcruntime140.lib") (Join-Path $OutDir "vcruntime.lib") -Force
Write-Output "done"
