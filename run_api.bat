@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion

cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    set "PYTHON_BIN=.venv\Scripts\python.exe"
) else (
    set "PYTHON_BIN=python"
)

if not exist ".env" (
    if exist ".env.example" (
        echo [UYARI] .env bulunamadi. .env.example'dan kopyalaniyor...
        copy /y ".env.example" ".env" >nul
        echo .env dosyasini duzenleyip API key'inizi girebilirsiniz.
    )
)

if not defined API_HOST set "API_HOST=127.0.0.1"
if not defined API_PORT set "API_PORT=8000"
set "EXTRA_ARGS="

:parse_args
if "%~1"=="" goto run_server
if "%~1"=="--port" ( set "API_PORT=%~2" & shift & shift & goto parse_args )
if "%~1"=="-p" ( set "API_PORT=%~2" & shift & shift & goto parse_args )
if "%~1"=="--host" ( set "API_HOST=%~2" & shift & shift & goto parse_args )
if "%~1"=="-h" ( set "API_HOST=%~2" & shift & shift & goto parse_args )
if "%~1"=="--reload" ( set "EXTRA_ARGS=--reload" & shift & goto parse_args )
echo [HATA] Bilinmeyen arguman: %~1
exit /b 1

:run_server
echo.
echo Code Health Bot API - http://%API_HOST%:%API_PORT%/docs
echo.
%PYTHON_BIN% -m uvicorn api.server:app --host %API_HOST% --port %API_PORT% %EXTRA_ARGS% --log-level info
