@echo off
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set REFS=/r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll /r:System.ServiceProcess.dll
set MAPS=/resource:keymap.txt,keymap.txt /resource:rectangle-keymap.txt,rectangle-keymap.txt
if not exist bin mkdir bin
for /f %%v in (..\mac\VERSION) do set VERSION=%%v
echo [assembly: System.Reflection.AssemblyVersion("%VERSION%.0")]> bin\Version.cs
"%CSC%" /nologo /codepage:65001 /optimize /target:winexe /out:bin\KeyBridge.exe %MAPS% %REFS% src\*.cs bin\Version.cs || exit /b 1
"%CSC%" /nologo /codepage:65001 /target:exe /out:bin\Tests.exe /main:Tests %MAPS% %REFS% src\*.cs bin\Version.cs tests\Tests.cs || exit /b 1
echo Build OK: bin\KeyBridge.exe
