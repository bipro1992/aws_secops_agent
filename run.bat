@echo off
echo ============================================================
echo AWS Security Audit System - Setup and Launch
echo ============================================================
echo.

REM Check if virtual environment exists
if not exist ".venv" (
    echo Creating virtual environment...
    python -m venv .venv
    echo Virtual environment created.
    echo.
)

REM Activate virtual environment and install dependencies
echo Activating virtual environment...
call .venv\Scripts\activate.bat

echo Installing dependencies...
pip install -r requirements.txt
echo.

REM Run Streamlit app
echo Starting Streamlit UI...
echo The application will open in your browser at:
echo http://localhost:8501
echo.
echo Press Ctrl+C to stop the server
echo ============================================================
echo.

.venv\Scripts\streamlit run ui\streamlit_security_audit.py

echo.
echo Shutting down...
echo Goodbye!
