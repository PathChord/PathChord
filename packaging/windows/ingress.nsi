Unicode True
RequestExecutionLevel user
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\PathChord"
Name "PathChord Ingress ${APP_VERSION}"
OutFile "${OUTPUT_PATH}"
!ifdef NUMERIC_VERSION
  VIProductVersion "${NUMERIC_VERSION}"
  VIAddVersionKey "ProductVersion" "${APP_VERSION}"
  VIAddVersionKey "FileVersion" "${APP_VERSION}"
  VIAddVersionKey "FileDescription" "PathChord ${APP_ROLE} Setup"
  VIAddVersionKey "LegalCopyright" "PathChord contributors"
!endif
InstallDir "$LOCALAPPDATA\PathChord"
!define MUI_ICON "pathchord.ico"
!define MUI_UNICON "pathchord.ico"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\pathchord-desktop.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

LangString Desktop ${LANG_ENGLISH} "Desktop client, Ingress and CLI"
LangString Desktop ${LANG_SIMPCHINESE} "桌面客户端、Ingress 和命令行工具"
LangString Service ${LANG_ENGLISH} "Register a system service (manual start, requires administrator)"
LangString Service ${LANG_SIMPCHINESE} "注册系统服务（手动启动，需要管理员权限）"
LangString ServiceFailed ${LANG_ENGLISH} "Service setup failed or was cancelled. The desktop client is installed."
LangString ServiceFailed ${LANG_SIMPCHINESE} "服务安装失败或已取消。桌面客户端已安装。"

Section "$(Desktop)" Client
  SectionIn RO
  SetOutPath "$INSTDIR"
  File /oname=pathchord-desktop.exe "${GUI_BINARY_PATH}"
  File /oname=pathchord-desktop-ingressd.exe "${DAEMON_BINARY_PATH}"
  File /oname=pathchord-desktop-ctl.exe "${CTL_BINARY_PATH}"
  File "..\..\LICENSE"
!ifdef WINTUN_DIR
  File "${WINTUN_DIR}\wintun.dll"
  File "${WINTUN_DIR}\Wintun-LICENSE.txt"
!endif
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\PathChord.lnk" "$INSTDIR\pathchord-desktop.exe"
  CreateShortcut "$DESKTOP\PathChord.lnk" "$INSTDIR\pathchord-desktop.exe"
  WriteRegStr HKCU "${KEY}" "DisplayName" "PathChord"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\pathchord-desktop.exe"
  WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
SectionEnd

Section /o "$(Service)" Machine
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=service.exe "${SERVICE_INSTALLER}"
  ClearErrors
  ; ExecShellWait does not return a child exit code. Propagate both UAC
  ; cancellation and the machine installer's actual result to silent callers.
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "$$p = Start-Process -FilePath (Join-Path $$PWD.Path service.exe) -Verb RunAs -ArgumentList /S -PassThru -Wait -ErrorAction Stop; exit $$p.ExitCode"' $0
  IfErrors failed
  StrCmp $0 0 done
  failed:
    SetErrorLevel 1
    MessageBox MB_ICONSTOP "$(ServiceFailed)" /SD IDOK
    Abort
  done:
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $0 HKLM "Software\PathChord" "Role"
  ${If} $0 == "egress"
    MessageBox MB_ICONSTOP "Uninstall the Egress role before installing Ingress." /SD IDOK
    Abort
  ${EndIf}
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/Service" $1
  ${IfNot} ${Errors}
    SectionSetFlags ${Machine} ${SF_SELECTED}
  ${EndIf}
FunctionEnd

Section "Uninstall"
  SetRegView 64
  Delete "$DESKTOP\PathChord.lnk"
  Delete "$SMPROGRAMS\PathChord.lnk"
  Delete "$INSTDIR\pathchord-desktop.exe"
  Delete "$INSTDIR\pathchord-desktop-ingressd.exe"
  Delete "$INSTDIR\pathchord-desktop-ctl.exe"
  Delete "$INSTDIR\LICENSE"
!ifdef WINTUN_DIR
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\Wintun-LICENSE.txt"
!endif
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "PathChord"
  StrCmp $0 '"$INSTDIR\pathchord-desktop.exe"' 0 +2
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "PathChord"
  DeleteRegKey HKCU "${KEY}"
SectionEnd
