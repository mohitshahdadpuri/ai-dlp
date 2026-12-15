; AI DLP Host - native-messaging host installer
; ---------------------------------------------------------------------------
; Build it with build-installer.ps1, which compiles the release binary first
; and then hands this file to ISCC. Compiling it directly works too, as long as
; the exe already exists:
;
;   ISCC.exe /DSourceDir="..\target\release" setup.iss
;
; Needs Inno Setup 6 (for WizardStyle and the Unicode Pascal Script).
;
; Per-user by design. Native messaging is registered under HKCU, the browser
; runs as the user, and asking for administrator to write a key the user
; already owns buys an elevation prompt and nothing else. PrivilegesRequired
; =lowest keeps the whole install inside the profile, so there is no UAC.

#define AppName      "AI DLP Host"
#define AppPublisher "AI DLP"
; Defaults are supplied by build-installer.ps1.
#define AppVersion "0.1.0"
#define SourceDir "..\target\release"

#define HostName "com.aidlp.regex_ocr"
#define ExeName "AIDLPAssist.exe"

; The ids that the "key" field in each manifest pins. Fixed, so the same
; on every machine, which lets the wizard offer them instead of sending
; people to chrome://extensions to look one up.
#define DefaultExtensionIds "cmhgjnhpgnphoaocgmaknbbjmcehbjme,bbaobfolcplfehhmbkhnpfabkaojdobg"

; The data files live beside Cargo.toml, not in the build output.
#define DataDir "..\"

[Setup]
AppId={{8F3C7A21-5E94-4C6B-9D02-1A7F4B8E2D53}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\AI DLP\Host
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=AIDLP-Host-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#ExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "chrome"; Description: "Google Chrome"; GroupDescription: "Register the local scan engine with:"
Name: "edge"; Description: "Microsoft Edge"; GroupDescription: "Register the local scan engine with:"

[Files]
Source: "{#SourceDir}\{#ExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DataDir}patterns.json"; DestDir: "{app}"; Flags: ignoreversion
; onlyifdoesntexist: this one is meant to be edited (log level, size cap), and
; an upgrade that overwrote it would throw away whatever was tuned.
Source: "{#DataDir}aidlp-host.json"; DestDir: "{app}"; Flags: onlyifdoesntexist
Source: "host-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion
; Image uploads are scanned with these on every host, whichever detector or file
; engine is configured. Without them every image is blocked.
Source: "{#DataDir}models\pp-ocrv5_mobile_det.onnx"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#DataDir}models\pp-ocrv5_mobile_rec.onnx"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#DataDir}models\ppocrv5_dict.txt"; DestDir: "{app}\models"; Flags: ignoreversion
#ifdef NerModelFile
Source: "{#DataDir}models\gliner\{#NerModelFile}"; DestDir: "{app}\models\gliner"; Flags: ignoreversion
Source: "{#DataDir}models\gliner\tokenizer.json"; DestDir: "{app}\models\gliner"; Flags: ignoreversion
Source: "{#DataDir}models\gliner\gliner_config.json"; DestDir: "{app}\models\gliner"; Flags: ignoreversion
#endif
; Tier 2 MiniLM, in the fastembed cache layout the host reads beside the exe.
#ifdef MiniLmSnapshot
Source: "{#MiniLmRef}"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\refs"; Flags: ignoreversion
Source: "{#MiniLmSnapshot}\model.onnx"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\snapshots\{#MiniLmRevision}"; Flags: ignoreversion
Source: "{#MiniLmSnapshot}\tokenizer.json"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\snapshots\{#MiniLmRevision}"; Flags: ignoreversion
Source: "{#MiniLmSnapshot}\config.json"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\snapshots\{#MiniLmRevision}"; Flags: ignoreversion
Source: "{#MiniLmSnapshot}\special_tokens_map.json"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\snapshots\{#MiniLmRevision}"; Flags: ignoreversion
Source: "{#MiniLmSnapshot}\tokenizer_config.json"; DestDir: "{app}\.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx\snapshots\{#MiniLmRevision}"; Flags: ignoreversion
#endif

[Registry]
; The value is the manifest path; Chrome reads that file to learn the exe and
; the allowed origins. uninsdeletekey takes the whole key out on removal.
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#HostName}.json"; Flags: uninsdeletekey; Tasks: chrome
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\{#HostName}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#HostName}.json"; Flags: uninsdeletekey; Tasks: edge

[UninstallDelete]
; Written at run time rather than installed, so Inno does not track them.
Type: files; Name: "{app}\{#HostName}.json"
Type: files; Name: "{app}\aidlp-host.log"

[Code]
var
  IdPage: TInputQueryWizardPage;
  NormalisedIds: String;

{ ---------------------------------------------------------------------------
  Extension ids

  Chrome matches the calling extension's origin exactly, so every extension
  allowed to use the local engine has to be named here. Unpacked extensions get
  a fresh id per profile, which is why this is asked rather than baked in.
  --------------------------------------------------------------------------- }

procedure InitializeWizard;
begin
  IdPage := CreateInputQueryPage(wpSelectTasks,
    'Extension IDs',
    'Which extensions may use the local scan engine?',
    'Open chrome://extensions with Developer mode on and copy the ID under the extension''s name.' + #13#10 +
    'The AI DLP popup also has a "Copy extension id" button.' + #13#10 + #13#10 +
    'Separate several IDs with commas. An ID left out here cannot reach the host.');
  IdPage.Add('Extension ID(s):', False);
end;

{ Pull the ids out of a manifest already on disk, so a repair or an upgrade
  offers what is registered today instead of a blank box. Deliberately a plain
  scan for the origin prefix - a JSON parser in Pascal Script would be a lot of
  code to read one array of strings. }
function ExistingIds(ManifestPath: String): String;
var
  Raw: AnsiString;
  Rest, Found, Id: String;
  P, Q: Integer;
begin
  Result := '';
  if not LoadStringFromFile(ManifestPath, Raw) then
    Exit;

  Rest := Raw;
  Found := '';
  P := Pos('chrome-extension://', Rest);
  while P > 0 do
  begin
    Rest := Copy(Rest, P + Length('chrome-extension://'), Length(Rest));
    Q := Pos('/', Rest);
    if Q > 1 then
    begin
      Id := Copy(Rest, 1, Q - 1);
      if Found = '' then
        Found := Id
      else
        Found := Found + ', ' + Id;
    end;
    P := Pos('chrome-extension://', Rest);
  end;
  Result := Found;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID <> IdPage.ID) or (IdPage.Values[0] <> '') then Exit;

  { Whatever is already registered wins, so a repair keeps the existing setup.
    Failing that, the ids this repo ships. Editable either way. }
  IdPage.Values[0] := ExistingIds(ExpandConstant('{app}\{#HostName}.json'));
  if IdPage.Values[0] = '' then
    IdPage.Values[0] := '{#DefaultExtensionIds}';
end;

{ Reduce one entry to a bare id. Everything people actually paste - a full
  chrome-extension:// origin, a trailing slash, surrounding spaces - is the
  same id, and Chrome would treat the difference as a different extension. }
function CleanId(Raw: String): String;
var
  Id: String;
begin
  Id := Trim(Raw);
  if Pos('chrome-extension://', LowerCase(Id)) = 1 then
    Id := Copy(Id, Length('chrome-extension://') + 1, Length(Id));
  while (Length(Id) > 0) and (Id[Length(Id)] = '/') do
    Id := Copy(Id, 1, Length(Id) - 1);
  Result := Trim(Id);
end;

function LooksLikeId(Id: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  if Length(Id) <> 32 then Exit;
  for I := 1 to 32 do
    if (Id[I] < 'a') or (Id[I] > 'p') then Exit;
  Result := True;
end;

{ Pascal Script has no split, and the separator people actually use varies:
  a comma, a semicolon, or just a space between two pasted ids. }
function NextSeparator(S: String; From: Integer): Integer;
var
  I: Integer;
  C: Char;
begin
  Result := 0;
  for I := From to Length(S) do
  begin
    C := S[I];
    if (C = ',') or (C = ';') or (C = ' ') or (C = #9) then
    begin
      Result := I;
      Exit;
    end;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Source, Piece, Id, Cleaned, Suspect: String;
  At, Sep: Integer;
begin
  Result := True;
  if CurPageID <> IdPage.ID then Exit;

  Source := IdPage.Values[0];
  Cleaned := '';
  Suspect := '';
  At := 1;

  while At <= Length(Source) do
  begin
    Sep := NextSeparator(Source, At);
    if Sep = 0 then
    begin
      Piece := Copy(Source, At, Length(Source));
      At := Length(Source) + 1;
    end
    else
    begin
      Piece := Copy(Source, At, Sep - At);
      At := Sep + 1;
    end;

    Id := CleanId(Piece);
    if Id <> '' then
    begin
      if not LooksLikeId(Id) then
      begin
        if Suspect = '' then Suspect := Id else Suspect := Suspect + ', ' + Id;
      end;
      if Cleaned = '' then Cleaned := Id else Cleaned := Cleaned + ',' + Id;
    end;
  end;

  if Cleaned = '' then
  begin
    MsgBox('Enter at least one extension ID.' + #13#10 +
           'Without one the host is installed but no extension can talk to it.',
           mbError, MB_OK);
    Result := False;
    Exit;
  end;

  if Suspect <> '' then
  begin
    { A warning, not a block: enterprise policy ids and future formats are not
      ours to refuse, and a typo here is silent otherwise.

      Note the leading '+' on the continuation lines below. Inno classifies a
      line by its first non-blank character, even in Pascal: '#' makes it a
      preprocessor directive and an opening square bracket makes it a section
      tag. Neither may begin a line of code or a comment. }
    if MsgBox('This does not look like a Chrome extension ID (32 letters, a-p):'
              + #13#10 + #13#10 + Suspect + #13#10 + #13#10
              + 'Install with it anyway?', mbConfirmation, MB_YESNO) = IDNO then
    begin
      Result := False;
      Exit;
    end;
  end;

  NormalisedIds := Cleaned;
end;

{ ---------------------------------------------------------------------------
  Post-install: write the manifest, then prove the host answers.

  Both are done by host-setup.ps1 - see its header for why they are not done
  here. The verification is the part that matters: everything up to this point
  can succeed and still leave a host that cannot start, and the extension is a
  bad place to discover that.
  --------------------------------------------------------------------------- }

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
  Cmd, Ids: String;
begin
  if CurStep <> ssPostInstall then Exit;

  { The wizard page never runs under /SILENT, so take the ids from the command
    line as well: setup.exe /SILENT /EXTENSIONID=abc...,def... }
  Ids := NormalisedIds;
  if Ids = '' then
    Ids := ExpandConstant('{param:ExtensionId}');
  if Ids = '' then
  begin
    MsgBox('No extension ID was given, so no host manifest was written.'
           + #13#10 + 'Re-run setup, or pass /EXTENSIONID=<id> to install unattended.',
           mbError, MB_OK);
    Exit;
  end;

  Cmd := '-NoProfile -ExecutionPolicy Bypass -File "' +
         ExpandConstant('{app}\host-setup.ps1') + '"' +
         ' -InstallDir "' + ExpandConstant('{app}') + '"' +
         ' -ExtensionId "' + Ids + '" -Merge';

  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
              Cmd, '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    MsgBox('Could not run host-setup.ps1, so the host manifest was not written.'
           + #13#10 + 'Run it by hand from ' + ExpandConstant('{app}') + '.',
           mbError, MB_OK);
    Exit;
  end;

  { 2 is "registered, but it did not answer" - the one outcome worth stopping
    for, because the install looks complete and nothing works. }
  if Code = 2 then
    MsgBox('The host is registered but did not answer a test message.' + #13#10 + #13#10 +
           'Check ' + ExpandConstant('{app}\aidlp-host.log') + ' and that ' +
           'patterns.json sits next to the executable.', mbInformation, MB_OK)
  else if Code <> 0 then
    MsgBox('host-setup.ps1 failed (exit code ' + IntToStr(Code) + ').' + #13#10 +
           'The host may not be registered.', mbError, MB_OK);
end;

{ The registry keys go with uninsdeletekey and the manifest with
  UninstallDelete, so this only catches the case where the manifest moved -
  cheap insurance against leaving a key pointing at nothing. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Ran: Boolean;
begin
  if CurUninstallStep <> usUninstall then Exit;

  Ran := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -ExecutionPolicy Bypass -File "' +
       ExpandConstant('{app}\host-setup.ps1') + '"' +
       ' -InstallDir "' + ExpandConstant('{app}') + '" -Remove',
       '', SW_HIDE, ewWaitUntilTerminated, Code);
end;
