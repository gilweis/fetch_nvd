@echo off
setlocal
cd /d "%~dp0"
if not exist logs mkdir logs
if "%PYTHON_EXE%"=="" set "PYTHON_EXE=python"
if "%OUTPUT_DIR%"=="" set "OUTPUT_DIR=delta_exports"
"%PYTHON_EXE%" -m fetch_nvd --api-key-file api_key.txt --output-dir "%OUTPUT_DIR%" --timestamp-file last_run_timestamp.txt --log logs\fetch_nvd.log
exit /b %ERRORLEVEL%
