@echo off
cd /d "%~dp0"
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
rem /MT: no runtime DLL. DEPENDENTLOADFLAG 0x800: Windows loads the other DLLs only from System32.
cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /MT /guard:cf /Brepro piped.cpp /link /Brepro /DEPENDENTLOADFLAG:0x800 /CETCOMPAT ncrypt.lib bcrypt.lib crypt32.lib advapi32.lib
