# USB Guardian — Phase 1

Portable Windows desktop application foundation for the USB Guardian project.

## Phase 1 includes
- WPF desktop shell and dashboard
- Dark and light theme switching
- Removable-drive detection and refresh
- Removable-drive capacity summary
- Folder selection dialog
- Basic in-session activity feedback

## Safety boundary
This phase does **not** encrypt, hide, move, overwrite, or delete files. The Lock Folder navigation item currently opens the folder-selection workflow only. Actual vault creation and encryption are Phase 2 work.

## Requirements
- Windows 10/11
- .NET 10 SDK
- Visual Studio 2026 with the .NET desktop development workload, or the .NET 10 SDK

## Run
```powershell
dotnet restore
dotnet run
```

## Publish a portable single-file executable
Run on Windows:
```powershell
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true
```

The output will be under `bin/Release/net10.0-windows/win-x64/publish/`.

## Important
Drive type reporting depends on how Windows exposes the USB device. Some USB SSDs and flash drives may appear as fixed disks and will not be included in the removable-drive count in this first phase. No destructive operations are implemented.
