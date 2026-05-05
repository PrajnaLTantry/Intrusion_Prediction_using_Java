@echo off
if not exist out mkdir out
setlocal EnableDelayedExpansion
if exist sources.txt del sources.txt
for /f "delims=" %%f in ('dir /s /b src\*.java') do (
    echo %%f>>sources.txt
)
javac -d out @sources.txt
if errorlevel 1 (
    echo Compilation failed.
    if exist sources.txt del sources.txt
    exit /b 1
)
if exist sources.txt del sources.txt
java -cp out com.intrusion.app.Main
