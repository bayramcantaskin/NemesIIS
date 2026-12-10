@echo off
rem NemesIIS.exe derleme - Windows'taki .NET Framework 4.x derleyicisi (indirme gerekmez)
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
"%CSC%" /nologo /target:winexe /optimize+ /out:NemesIIS.exe /win32manifest:app.manifest /win32icon:NemesIIS.ico ^
  /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Core.dll ^
  /resource:NemesIIS-Tarama.ps1,NemesIIS-Tarama.ps1 /resource:NemesIIS-Yama.ps1,NemesIIS-Yama.ps1 NemesIIS.cs AgKesfi.cs Guncelleme.cs
