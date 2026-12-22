@echo off
rem Build the STL identification reference and held-out corpora.
rem
rem Layout:
rem   gen\ref\stl_ref.cpp      - reference surface (gen_corpus.py)
rem   gen\eval\stl_eval.cpp    - held-out surface (gen_corpus.py)
rem   gen\build\ref_*.obj/.exe/.pdb  - reference variants (pcf reads the objects)
rem   gen\build\eval_*.exe/.pdb      - held-out variants
rem
rem Flags mirror tests\bench\stackagg\build.bat: /GS- (no stack cookies), /MD (small exe),
rem /Z7 (debug info in the object + PDB via the linker), /INCREMENTAL:NO (no import jump stubs).
rem The reference objects are compiled without /GL: pcf needs ordinary COFF symbols.

setlocal
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"

if not exist gen\build mkdir gen\build || exit /b 1
if not exist gen\ref\stl_ref.cpp (
  echo ERROR: gen\ref\stl_ref.cpp missing; run gen_corpus.py first
  exit /b 1
)
if not exist gen\eval\stl_eval.cpp (
  echo ERROR: gen\eval\stl_eval.cpp missing; run gen_corpus.py first
  exit /b 1
)

set COMMON=/nologo /std:c++20 /EHsc /W3 /GS- /MD /Z7

rem ---- reference variants (object for FLIRT, exe + pdb for the reference DB) ----
call :build_ref ref_od /Od /Oy- || exit /b 1
call :build_ref ref_od_ob2 /Od /Ob2 /Oy- || exit /b 1
call :build_ref ref_o1 /O1 /Oy- || exit /b 1

rem ---- held-out MSVC variants ----
call :build_eval eval_od /Od /Oy- || exit /b 1
call :build_eval eval_o2 /O2 /Oy- || exit /b 1

rem ---- held-out icx leg (skipped, not failed, when icx-cl is unavailable) ----
if not defined IDEVARS if exist "D:\Intel\oneAPI\setvars.bat" set "IDEVARS=D:\Intel\oneAPI\setvars.bat"
if defined IDEVARS call "%IDEVARS%" >nul 2>nul
where icx-cl >nul 2>nul
if errorlevel 1 goto :noicx
icx-cl /nologo /Od /Z7 /EHsc /std:c++20 /GS- /Oy- /c /Fo:gen\build\eval_icx.obj gen\eval\stl_eval.cpp || exit /b 1
icx-cl /nologo /Od /Z7 /EHsc /std:c++20 /GS- /Oy- /Fe:gen\build\eval_icx.exe /Fd:gen\build\eval_icx.pdb gen\eval\stl_eval.cpp /link /DEBUG /INCREMENTAL:NO || exit /b 1
echo built gen\build\eval_icx.exe
goto :done

:noicx
echo icx-cl unavailable; skipping eval_icx.exe

:done
del /q gen\build\*.ilk gen\build\*.exp 2>nul
echo built STL identification corpora in %~dp0gen\build
endlocal
exit /b 0

:build_ref
set NAME=%~1
set FLAGS=%~2 %~3 %~4
cl /c %COMMON% %FLAGS% /Gy /Fo:gen\build\%NAME%.obj gen\ref\stl_ref.cpp || exit /b 1
link /nologo /DEBUG /INCREMENTAL:NO /OUT:gen\build\%NAME%.exe /PDB:gen\build\%NAME%.pdb gen\build\%NAME%.obj || exit /b 1
echo built gen\build\%NAME%.exe
exit /b 0

:build_eval
set NAME=%~1
set FLAGS=%~2 %~3 %~4
cl /c %COMMON% %FLAGS% /Fo:gen\build\%NAME%.obj gen\eval\stl_eval.cpp || exit /b 1
link /nologo /DEBUG /INCREMENTAL:NO /OUT:gen\build\%NAME%.exe /PDB:gen\build\%NAME%.pdb gen\build\%NAME%.obj || exit /b 1
echo built gen\build\%NAME%.exe
exit /b 0
