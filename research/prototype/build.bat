@echo off
rem ---------------------------------------------------------------------------
rem Build the type-rounding benchmark.
rem
rem The benchmark links against the repository's inference core (src/trex/*.cpp).
rem It compiles those sources directly with the dynamic CRT (/MD) instead of using
rem the pre-built static library, because this machine's Visual Studio
rem installation ships libcmt.lib but not libircmt.lib, so /MT executables cannot
rem be linked here.
rem
rem Usage (from the repository root):  research\prototype\build.bat
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0\..\.."

if not exist research\prototype\obj mkdir research\prototype\obj

echo [1/2] compiling ...
cl /nologo /std:c++20 /EHsc /O2 /MD /I include /c ^
   research\prototype\rounding_bench.cpp ^
   src\trex\*.cpp ^
   /Fo:research\prototype\obj\
if errorlevel 1 exit /b 1

echo [2/2] linking ...
link /nologo research\prototype\obj\*.obj /OUT:research\prototype\rounding_bench.exe
if errorlevel 1 exit /b 1

echo built research\prototype\rounding_bench.exe
endlocal
