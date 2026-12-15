@echo off
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set WPF=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF
if not exist "%CSC%" (
    echo [ERROR] Built-in Windows .NET 4.x compiler not found: %CSC%
    exit /b 1
)
if not exist dist mkdir dist

set ICON_ARG=
if exist src\app.ico set ICON_ARG=/win32icon:src\app.ico

set AVATAR_ARG=
if exist src\avatar_256.png set AVATAR_ARG=/resource:src\avatar_256.png,LoyVpnJp.avatar.png

"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu /utf8output ^
    /win32manifest:src\app.manifest ^
    %ICON_ARG% ^
    %AVATAR_ARG% ^
    /r:System.dll ^
    /r:System.Core.dll ^
    /r:System.Net.Http.dll ^
    /r:System.Xaml.dll ^
    /r:"%WPF%\WindowsBase.dll" ^
    /r:"%WPF%\PresentationCore.dll" ^
    /r:"%WPF%\PresentationFramework.dll" ^
    /out:dist\LoyVPN-JP.exe ^
    src\LoyVpnJp.cs
if errorlevel 1 exit /b 1
echo [OK] Built dist\LoyVPN-JP.exe
dir dist\LoyVPN-JP.exe
