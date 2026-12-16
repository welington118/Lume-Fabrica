# Windows desktop starter — .NET WPF

Minimal Windows-only desktop starter for the factory. WPF is intentionally Windows-specific; do not treat it as a cross-platform UI.

## Requirements
- Windows host/runner.
- .NET SDK compatible with the target framework in `Lume.Windows.csproj`.
- Windows desktop runtime/SDK.

## Build
```powershell
dotnet restore .\Lume.Windows.csproj
dotnet build .\Lume.Windows.csproj --configuration Debug
```

## Validation status
Template scaffold only. No Windows build or runtime test has been executed by this change. A Windows runner and evidence are required before marking it validated.
