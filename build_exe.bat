@echo off
echo ======================================================================
echo           NetDiagPro Standalone Portable EXE Builder
echo ======================================================================
echo.

cd /d "%~dp0"

echo [INFO] Building standalone portable executable via PyInstaller...
.venv\Scripts\pyinstaller.exe --noconfirm --clean NetDiagPro.spec

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ======================================================================
    echo  SUCCESS: NetDiagPro.exe generated successfully!
    echo  Location: %~dp0dist\NetDiagPro.exe
    echo ======================================================================
) else (
    echo.
    echo [ERROR] Build failed. Please check log messages above.
)
