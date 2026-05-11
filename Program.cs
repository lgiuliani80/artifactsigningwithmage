using Azure.Developer.ArtifactSigning.CryptoProvider;
using Azure.Identity;
using ArtifactSigningWithMage;

if (args.Length < 2)
{
    Console.Error.WriteLine("Usage: ArtifactSigningWithMage <manifest-path> <metadata-json-path>");
    Console.Error.WriteLine();
    Console.Error.WriteLine("Signs a ClickOnce manifest (.application or .manifest) using");
    Console.Error.WriteLine("a certificate from Azure Artifact Signing (Trusted Signing).");
    Console.Error.WriteLine();
    Console.Error.WriteLine("Arguments:");
    Console.Error.WriteLine("  manifest-path       Path to the .application or .manifest file to sign");
    Console.Error.WriteLine("  metadata-json-path  Path to the metadata.json with signing account details");
    Console.Error.WriteLine();
    Console.Error.WriteLine("Prerequisites:");
    Console.Error.WriteLine("  - Azure CLI login: az login");
    Console.Error.WriteLine("  - Artifact Signing Certificate Profile Signer role assigned");
    return 1;
}

var manifestPath = Path.GetFullPath(args[0]);
var metadataPath = Path.GetFullPath(args[1]);

if (!File.Exists(manifestPath))
{
    Console.Error.WriteLine($"Error: Manifest file not found: {manifestPath}");
    return 1;
}

if (!File.Exists(metadataPath))
{
    Console.Error.WriteLine($"Error: Metadata file not found: {metadataPath}");
    return 1;
}

try
{
    Console.WriteLine($"Loading metadata from: {metadataPath}");
    var metadata = SigningMetadata.Load(metadataPath);

    Console.WriteLine($"  Endpoint:            {metadata.Endpoint}");
    Console.WriteLine($"  Account:             {metadata.CodeSigningAccountName}");
    Console.WriteLine($"  Certificate Profile: {metadata.CertificateProfileName}");

    // Configure DefaultAzureCredential with exclusions from metadata.json
    var credentialOptions = new DefaultAzureCredentialOptions();
    if (metadata.ExcludeCredentials != null)
    {
        foreach (var exclude in metadata.ExcludeCredentials)
        {
            switch (exclude)
            {
                case "EnvironmentCredential":
                    credentialOptions.ExcludeEnvironmentCredential = true; break;
                case "ManagedIdentityCredential":
                    credentialOptions.ExcludeManagedIdentityCredential = true; break;
                case "WorkloadIdentityCredential":
                    credentialOptions.ExcludeWorkloadIdentityCredential = true; break;
                case "SharedTokenCacheCredential":
                    credentialOptions.ExcludeSharedTokenCacheCredential = true; break;
                case "VisualStudioCredential":
                    credentialOptions.ExcludeVisualStudioCredential = true; break;
                case "VisualStudioCodeCredential":
                    credentialOptions.ExcludeVisualStudioCodeCredential = true; break;
                case "AzureCliCredential":
                    credentialOptions.ExcludeAzureCliCredential = true; break;
                case "AzurePowerShellCredential":
                    credentialOptions.ExcludeAzurePowerShellCredential = true; break;
                case "AzureDeveloperCliCredential":
                    credentialOptions.ExcludeAzureDeveloperCliCredential = true; break;
                case "InteractiveBrowserCredential":
                    credentialOptions.ExcludeInteractiveBrowserCredential = true; break;
            }
        }
    }

    var credential = new DefaultAzureCredential(credentialOptions);

    // Create Azure Artifact Signing context
    Console.WriteLine("Connecting to Azure Artifact Signing...");
    var context = new AzSignContext(
        tokenCredential: credential,
        accountName: metadata.CodeSigningAccountName,
        certProfile: metadata.CertificateProfileName,
        baseUrl: new Uri(metadata.Endpoint));

    // Retrieve the signing certificate and chain
    Console.WriteLine("Retrieving signing certificate...");
    var signingCert = context.GetSigningCertificate();
    Console.WriteLine($"  Subject: {signingCert.SubjectName.Name}");
    Console.WriteLine($"  Thumbprint: {signingCert.Thumbprint}");
    Console.WriteLine($"  Valid: {signingCert.NotBefore:yyyy-MM-dd} to {signingCert.NotAfter:yyyy-MM-dd}");

    // Create the RSA provider backed by Azure Artifact Signing
    // RSAAzSign delegates SignHash calls to the Trusted Signing service
    var rsaProvider = new RSAAzSign(context);

    // Attempt to get the full certificate chain for inclusion in the signature
    Console.WriteLine("Retrieving certificate chain...");
    try
    {
        var certChain = context.GetCertChain();
        Console.WriteLine($"  Chain length: {certChain.Count} certificate(s)");

        Console.WriteLine($"Signing manifest: {manifestPath}");
        ManifestSigner.SignManifest(manifestPath, rsaProvider, signingCert, certChain);
    }
    catch
    {
        // Fall back to signing with just the leaf certificate
        Console.WriteLine("  Could not retrieve full chain, using leaf certificate only.");
        Console.WriteLine($"Signing manifest: {manifestPath}");
        ManifestSigner.SignManifest(manifestPath, rsaProvider, signingCert);
    }

    Console.WriteLine("Manifest signed successfully.");
    return 0;
}
catch (AuthenticationFailedException ex)
{
    Console.Error.WriteLine($"Authentication failed: {ex.Message}");
    Console.Error.WriteLine("Ensure you are logged in via 'az login' and have the");
    Console.Error.WriteLine("'Artifact Signing Certificate Profile Signer' role assigned.");
    return 2;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    return 1;
}
