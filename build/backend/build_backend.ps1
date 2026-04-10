$ErrorActionPreference = "Stop"

# ----------------- Python launcher resolution -----------------
$PyExe = "python"
$PyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    $PyExe = "py"
    $PyArgs = @("-3")
}

function Run-Py {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Args)
    & $PyExe @PyArgs @Args
    if ($LASTEXITCODE -ne 0) { throw "Python command failed: $PyExe $($PyArgs -join ' ') $($Args -join ' ') (exit=$LASTEXITCODE)" }
}

# ----------------- Output dir -----------------
$OutDir = "backend-dist/wizard-backend"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# ----------------- Install deps for packaging -----------------
# PyInstaller is required for CI builds.
# Install root requirements (app.py imports) + backend requirements (server entrypoint).
if (Test-Path "requirements.txt") {
    try { Run-Py -m pip install --upgrade pip } catch { }
    Run-Py -m pip install -r requirements.txt
}

if (Test-Path "backend/requirements.txt") {
    Run-Py -m pip install -r backend/requirements.txt
}

# Ensure PyInstaller exists
Run-Py -m pip install pyinstaller==6.16.0

function AddDataArg($dir) {
    if (Test-Path $dir) { return @("--add-data", "$dir;$dir") } else { return @() }
}
function AddBin($file) {
    if (Test-Path $file) { return @("--add-binary", "$file;.") } else { return @() }
}

# --- Auto-collect DLLs from Conda if building with Anaconda ---
$dllArgs = @()
$prefix = $env:CONDA_PREFIX
if ($prefix -and (Test-Path $prefix)) {
    $dllDirs = @(
        (Join-Path $prefix "Library\\bin"),
        (Join-Path $prefix "DLLs"),
        $prefix
    ) | Where-Object { Test-Path $_ }

    $patterns = @(
        "ffi.dll","libffi*.dll",
        "libcrypto-3*.dll","libssl-3*.dll",
        "libexpat*.dll","liblzma*.dll","LIBBZ2*.dll","zlib*.dll",
        "msvcp140*.dll","vcruntime140*.dll","vcruntime140_1*.dll"
    )

    foreach ($dir in $dllDirs) {
        foreach ($pat in $patterns) {
            Get-ChildItem -Path $dir -Filter $pat -ErrorAction SilentlyContinue | ForEach-Object {
                $dllArgs += AddBin $_.FullName
            }
        }
    }
}

$addData = @()
$addData += AddDataArg "static"
$addData += AddDataArg "templates"
$addData += AddDataArg "dsc_module"
$addData += AddDataArg "backend"

$cmd = @(
  "backend/server.py",
  "--name", "wizard-backend",
  "--onefile",
  "--noconsole",
  "--noconfirm",
  "--clean",
  "--distpath", $OutDir,
  "--paths", "backend",
  "--exclude-module", "IPython",
  "--exclude-module", "PyQt5",
  "--exclude-module", "matplotlib",
  "--exclude-module", "PIL",
  "--exclude-module", "numpy",
  "--exclude-module", "sphinx",
  "--exclude-module", "docutils",
  "--exclude-module", "zmq"
) + $addData + $dllArgs

Run-Py -m PyInstaller @cmd

Write-Host "[ok] backend built to $OutDir"