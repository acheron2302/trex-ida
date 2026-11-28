@echo off
setlocal
rem Build the benchmark corpus in four configurations:
rem   stripped + /O2  (the analysis input; no PDB / no type information)
rem   debug    + /O2  (the same code plus a PDB, for the ground-truth dump)
rem   stripped + /Od  (the same source with calls/locals kept by the optimizer)
rem   debug    + /Od
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"

if not exist build\debug mkdir build\debug || exit /b 1
if not exist build\stripped mkdir build\stripped || exit /b 1
if not exist build\obj\debug mkdir build\obj\debug || exit /b 1
if not exist build\obj\stripped mkdir build\obj\stripped || exit /b 1

set SRC=fixtures\hard_structures.cpp
set COMMON=/nologo /std:c++20 /EHsc /GS- /W3

rem ---- stripped /O2 ----
cl %COMMON% /O2 /Fo:build\obj\stripped\hard_structures_o2.obj ^
  /Fe:build\stripped\hard_structures_o2.exe %SRC% || exit /b 1
del /q build\stripped\hard_structures_o2.pdb 2>nul

rem ---- debug /O2 ----
cl %COMMON% /O2 /Zi /Fd:build\debug\hard_structures_o2.pdb ^
  /Fo:build\obj\debug\hard_structures_o2.obj ^
  /Fe:build\debug\hard_structures_o2.exe %SRC% ^
  /link /DEBUG /PDB:build\debug\hard_structures_o2.pdb || exit /b 1

rem ---- stripped /Od ----
cl %COMMON% /Od /Fo:build\obj\stripped\hard_structures_od.obj ^
  /Fe:build\stripped\hard_structures_od.exe %SRC% || exit /b 1
del /q build\stripped\hard_structures_od.pdb 2>nul

rem ---- debug /Od ----
cl %COMMON% /Od /Zi /Fd:build\debug\hard_structures_od.pdb ^
  /Fo:build\obj\debug\hard_structures_od.obj ^
  /Fe:build\debug\hard_structures_od.exe %SRC% ^
  /link /DEBUG /PDB:build\debug\hard_structures_od.pdb || exit /b 1

rem Only the executables and the two debug PDBs are needed.
del /q build\obj\debug\*.obj 2>nul
del /q build\obj\stripped\*.obj 2>nul
del /q build\debug\*.lib build\debug\*.exp build\debug\*.ilk 2>nul
del /q build\stripped\*.lib build\stripped\*.exp build\stripped\*.ilk 2>nul
del /q build\stripped\*.pdb 2>nul

if not exist build\stripped\hard_structures_o2.exe exit /b 1
if not exist build\debug\hard_structures_o2.exe exit /b 1
if not exist build\stripped\hard_structures_od.exe exit /b 1
if not exist build\debug\hard_structures_od.exe exit /b 1
if not exist build\debug\hard_structures_o2.pdb exit /b 1
if not exist build\debug\hard_structures_od.pdb exit /b 1

echo built %~dp0build\{stripped,debug}\hard_structures_{o2,od}.exe
endlocal
