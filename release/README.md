# NetDiagPro

**Network Diagnostic & Troubleshooting Toolkit**

NetDiagPro is a portable, standalone Windows desktop application designed for network diagnostics, troubleshooting, and system connectivity analysis.

---

## Technical Highlights

- **Framework**: Python 3.13 + PySide6 (Qt for Python)
- **Packaging**: PyInstaller standalone single-file EXE (`--onefile`, `--noconsole`)
- **Portability**: Completely portable standalone Windows executable (`NetDiagPro.exe`). Runs directly on Windows 10/11 64-bit without requiring Python, PySide6, or any runtime installers.

---

## Project Structure

```text
NetDiagPro/
│
├── app.py                     # Main application entry point
├── NetDiagPro.spec            # PyInstaller build specification
├── requirements.txt           # Python dependency declarations
├── README.md                  # Project documentation
├── .gitignore                 # Version control rules
├── build_exe.bat              # One-click Windows build script
│
├── gui/                       # GUI components & views
│   ├── __init__.py
│   └── main_window.py         # Primary PySide6 Window
│
├── engine/                    # Diagnostic execution engine (Phase 1+)
│   └── __init__.py
│
├── parsers/                   # Output & protocol parsers
│   └── __init__.py
│
├── analyzers/                 # Health check & analysis logic
│   └── __init__.py
│
├── reports/                   # Report export modules
│   └── __init__.py
│
├── models/                    # Data models & schemas
│   └── __init__.py
│
├── utils/                     # System & platform helper utilities
│   └── __init__.py
│
├── tests/                     # Test suite
│   └── __init__.py
│
├── assets/                    # Application icons, images & UI stylesheets
├── logs/                      # Application runtime log files
└── reports_output/            # Exported diagnostic reports directory
```

---

## Development Setup

### Prerequisites
- Windows 10 or 11 (64-bit)
- Python 3.10+ (Development machine only)

### Setting Up Environment

1. Create a local virtual environment:
   ```cmd
   py -m venv .venv
   ```

2. Activate the virtual environment:
   ```cmd
   .venv\Scripts\activate.bat
   ```

3. Install requirements:
   ```cmd
   pip install -r requirements.txt
   ```

4. Run the development application:
   ```cmd
   python app.py
   ```

---

## Packaging Portable Standalone EXE

To generate `NetDiagPro.exe`:

### Method 1: Automatic Build Script
Double-click or execute:
```cmd
build_exe.bat
```

### Method 2: Manual Command
```cmd
.venv\Scripts\pyinstaller --noconfirm --clean NetDiagPro.spec
```

The resulting standalone executable will be located at:
`dist\NetDiagPro.exe`

### Portable Deployment
Copy `NetDiagPro.exe` to any Windows 10/11 64-bit target PC and run it directly. No installation or setup required.
