; Single-file candidates in the shared Start Menu, anchored by the real installer manifest.
; Compile on the PC with /DFixture=<absolute path to the compiled close-lockers fixture>.
[Setup]
AppId=PurgeCloseFileFixture
AppName=PurgeCloseFileFixture
AppVersion=1.0
AppPublisher=Purge VM Rig
DefaultDirName={autopf}\PurgeCloseFileFixture
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
DefaultGroupName=PurgeCloseFileFixture
OutputBaseFilename=close-lockers-files
UninstallDisplayIcon={app}\PurgeCloseHolder.exe

[Files]
Source: "{#Fixture}"; DestDir: "{app}"; DestName: "PurgeCloseHolder.exe"

[Icons]
Name: "{commonprograms}\PurgeClose-single-file"; Filename: "{app}\PurgeCloseHolder.exe"
Name: "{commonprograms}\PurgeClose-undo-before"; Filename: "{app}\PurgeCloseHolder.exe"
Name: "{commonprograms}\PurgeClose-undo-stage"; Filename: "{app}\PurgeCloseHolder.exe"
Name: "{commonprograms}\PurgeClose-cap"; Filename: "{app}\PurgeCloseHolder.exe"
; Shortcuts in their own folder: the guest setup removes the inherited per-user delete rights from this folder so the
; files are single files under an administrator-only ancestry (boot-time move, undo and holder-cap cases).
Name: "{commonprograms}\PurgeCloseBoot\PurgeClose-boot-undo-before"; Filename: "{app}\PurgeCloseHolder.exe"
Name: "{commonprograms}\PurgeCloseBoot\PurgeClose-boot-undo-stage"; Filename: "{app}\PurgeCloseHolder.exe"
Name: "{commonprograms}\PurgeCloseBoot\PurgeClose-boot-cap"; Filename: "{app}\PurgeCloseHolder.exe"
