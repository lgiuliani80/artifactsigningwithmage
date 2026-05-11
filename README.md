# ClickOnce Manifest Signing with Azure Artifact Signing

Signs ClickOnce manifests (`.application`, `.manifest`) using a certificate from Azure Artifact Signing (Trusted Signing), replacing the need for `mage.exe -Sign` with a PFX.

## Prerequisites

- .NET 8 SDK
- Azure CLI (`az login`)
- **Artifact Signing Certificate Profile Signer** role assigned to your account
- A `metadata.json` with your signing account details:

```json
{
  "Endpoint": "https://eus.codesigning.azure.net/",
  "CodeSigningAccountName": "your-account",
  "CertificateProfileName": "your-cert-profile"
}
```

## Build

```powershell
dotnet build
```

## Usage

```powershell
# Sign the application manifest first, then the deployment manifest
dotnet run -- "<path-to>.exe.manifest" "metadata.json"
dotnet run -- "<path-to>.application" "metadata.json"
```

## Generate test manifests

```powershell
dotnet tool install --global Microsoft.DotNet.Mage

mkdir C:\temp\clickonce-test
dotnet new console -o C:\temp\clickonce-test\MyTestApp
dotnet publish C:\temp\clickonce-test\MyTestApp -o C:\temp\clickonce-test\publish\1.0.0

dotnet mage -new Application `
  -ToFile C:\temp\clickonce-test\publish\1.0.0\MyTestApp.exe.manifest `
  -FromDirectory C:\temp\clickonce-test\publish\1.0.0 `
  -Version 1.0.0.0 -Name "MyTestApp"

dotnet mage -new Deployment `
  -ToFile C:\temp\clickonce-test\publish\MyTestApp.application `
  -AppManifest C:\temp\clickonce-test\publish\1.0.0\MyTestApp.exe.manifest `
  -Version 1.0.0.0 -Name "MyTestApp"
```

## Verify signatures

```powershell
dotnet mage -Verify "C:\temp\clickonce-test\publish\1.0.0\MyTestApp.exe.manifest"
dotnet mage -Verify "C:\temp\clickonce-test\publish\MyTestApp.application"
```
