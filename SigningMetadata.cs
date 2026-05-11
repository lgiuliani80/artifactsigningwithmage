using System.Text.Json;
using System.Text.Json.Serialization;

namespace ArtifactSigningWithMage;

public class SigningMetadata
{
    [JsonPropertyName("Endpoint")]
    public string Endpoint { get; set; } = "";

    [JsonPropertyName("CodeSigningAccountName")]
    public string CodeSigningAccountName { get; set; } = "";

    [JsonPropertyName("CertificateProfileName")]
    public string CertificateProfileName { get; set; } = "";

    [JsonPropertyName("CorrelationId")]
    public string? CorrelationId { get; set; }

    [JsonPropertyName("ExcludeCredentials")]
    public string[]? ExcludeCredentials { get; set; }

    public static SigningMetadata Load(string path)
    {
        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<SigningMetadata>(json)
            ?? throw new InvalidOperationException($"Failed to deserialize metadata from: {path}");
    }
}
