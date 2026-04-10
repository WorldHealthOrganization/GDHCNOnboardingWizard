@echo off
setlocal enabledelayedexpansion

REM Resolve the repository root so the script can be launched from any folder.
set SCRIPT_DIR=%~dp0
pushd "%SCRIPT_DIR%\..\.." 1>nul 2>nul
if errorlevel 1 (
  echo ERROR: Could not cd to repo root from %SCRIPT_DIR%
  exit /b 1
)

set ROOT=%CD%
set BACKEND=%ROOT%\backend\server.py

if not exist "%BACKEND%" (
  echo ERROR: backend\server.py not found at "%BACKEND%"
  popd
  exit /b 1
)

echo [1/3] Installing Python deps...
where py >nul 2>nul && (set PY_CMD=py -3) || (set PY_CMD=python)

%PY_CMD% -m pip install --upgrade pip || (echo pip upgrade failed & popd & exit /b 1)
%PY_CMD% -m pip install -r "%ROOT%\requirements.txt" || (echo requirements install failed & popd & exit /b 1)
%PY_CMD% -m pip install pyinstaller || (echo pyinstaller install failed & popd & exit /b 1)

echo [2/3] Building backend (PyInstaller, onedir)...
REM Keep build paths short to avoid Windows MAX_PATH issues during PyInstaller runs.
set WORKDIR=%ROOT%\pybd
set DISTDIR=%ROOT%\pydist
if exist "%WORKDIR%" rmdir /S /Q "%WORKDIR%"
if exist "%DISTDIR%" rmdir /S /Q "%DISTDIR%"
if exist "%ROOT%\backend-dist" rmdir /S /Q "%ROOT%\backend-dist"
mkdir "%WORKDIR%" || (echo failed to create WORKDIR & popd & exit /b 1)
mkdir "%DISTDIR%" || (echo failed to create DISTDIR & popd & exit /b 1)

%PY_CMD% -m PyInstaller ^
  --noconfirm ^
  --clean ^
  --onedir ^
  --name wizard-backend ^
  --workpath "%WORKDIR%" ^
  --distpath "%DISTDIR%" ^
  "%BACKEND%"

if errorlevel 1 (
  echo PyInstaller failed.
  popd
  exit /b 1
)

echo [3/3] Staging artifacts for Electron...
mkdir "%ROOT%\backend-dist" || (echo failed to create backend-dist & popd & exit /b 1)
if not exist "%DISTDIR%\wizard-backend" (
  echo ERROR: Expected folder not found: "%DISTDIR%\wizard-backend"
  popd
  exit /b 1
)
move "%DISTDIR%\wizard-backend" "%ROOT%\backend-dist\wizard-backend" >nul || (
  echo ERROR: Could not move built backend to backend-dist
  popd
  exit /b 1
)

echo Done. You can now run: npm run dist
popd
exit /b 0