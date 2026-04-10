# Param block must be at the very top
param(
    [string]$GitPath    = "resources\bin\git\bin\git.exe",     # Path to Git
    [string]$GpgPath    = "resources\bin\gnupg\bin\gpg.exe",   # Path to GPG
    [string]$PythonPath = "resources\python\python.exe"        # Path to Python (with PyInstaller installed)
)

# ----------------- helpers -----------------

function Ensure-Dir([string]$p){
    if (-not (Test-Path -LiteralPath $p)) {
        New-Item -ItemType Directory -Path $p | Out-Null
    }
}

Write-Host "=== Checking paths for embedded tools ==="

# Git Check
if (Test-Path $GitPath) {
    Write-Host "Git found at: $GitPath"
} else {
    Write-Host "WARNING: Git not found at the specified path: $GitPath"
}

# GPG Check
if (Test-Path $GpgPath) {
    Write-Host "GPG found at: $GpgPath"
} else {
    Write-Host "WARNING: GPG not found at the specified path: $GpgPath"
}

# Python Check
if (Test-Path $PythonPath) {
    Write-Host "Python found at: $PythonPath"
} else {
    Write-Host "ERROR: Python not found at the specified path: $PythonPath"
    exit 1
}

Write-Host "=== Paths checked successfully ==="

# ----------------- resolve project paths -----------------

$ScriptRoot  = Split-Path -Parent $MyInvocation.MyCommand.Path
# project root is two levels up: build/backend -> .
$ProjectRoot = Resolve-Path (Join-Path $ScriptRoot "..\..")

Write-Host "Project root: $ProjectRoot"

$BackendDistDir = Join-Path $ProjectRoot "backend-dist"
Ensure-Dir $BackendDistDir

$DistDir  = Join-Path $ProjectRoot "dist-backend"
$BuildDir = Join-Path $ProjectRoot "build-backend"

# Clean previous PyInstaller output
if (Test-Path $DistDir)  { Remove-Item $DistDir  -Recurse -Force }
if (Test-Path $BuildDir) { Remove-Item $BuildDir -Recurse -Force }

# ----------------- build with PyInstaller -----------------

Write-Host "=== Building backend with PyInstaller ==="
Set-Location $ProjectRoot

# Extra data: templates, static (includes images + i18n.js + i18n/*.json), dsc_module
# On Windows, --add-data uses SRC;DEST with ';' as separator.
$pyArgs = @(
    "backend\server.py",
    "--name", "wizard-backend",
    "--onefile",
    "--noconfirm",
    "--clean",
    "--distpath", $DistDir,
    "--workpath", $BuildDir,
    "--add-data", "templates;templates",
    "--add-data", "static;static",
    "--add-data", "dsc_module;dsc_module"
)

# Call: python.exe -m PyInstaller ...
& $PythonPath -m PyInstaller @pyArgs
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller build failed with exit code $LASTEXITCODE" -ForegroundColor Red
    exit $LASTEXITCODE
}

# ----------------- copy result to backend-dist -----------------

$SrcExe = Join-Path $DistDir "wizard-backend.exe"
$DstExe = Join-Path $BackendDistDir "wizard-backend.exe"

if (-not (Test-Path $SrcExe)) {
    Write-Host "ERROR: Expected backend exe not found at $SrcExe" -ForegroundColor Red
    exit 1
}

Copy-Item -Path $SrcExe -Destination $DstExe -Force

# Also copy templates and static next to the EXE so Flask can serve them in frozen mode
$TemplatesSrc = Join-Path $ProjectRoot "templates"
$StaticSrc    = Join-Path $ProjectRoot "static"

if (Test-Path $TemplatesSrc) {
    Copy-Item -Path $TemplatesSrc -Destination (Join-Path $BackendDistDir "templates") -Recurse -Force
}

if (Test-Path $StaticSrc) {
    Copy-Item -Path $StaticSrc -Destination (Join-Path $BackendDistDir "static") -Recurse -Force
}

Write-Host "Backend built successfully:"
Write-Host "  EXE:      $DstExe"
Write-Host "  Templates: $(Join-Path $BackendDistDir 'templates')"
Write-Host "  Static:    $(Join-Path $BackendDistDir 'static')"
Write-Host "=== Done ==="