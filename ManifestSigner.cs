using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace ArtifactSigningWithMage;

/// <summary>
/// Signs ClickOnce manifest files (.application, .manifest) using XMLDSig
/// with Authenticode publisher license, compatible with mage.exe output.
/// </summary>
public static class ManifestSigner
{
    // XMLDSig namespaces
    private const string SignatureNs = "http://www.w3.org/2000/09/xmldsig#";
    private const string Sha256DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256";
    private const string Sha256SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    private const string ExcC14NMethod = "http://www.w3.org/2001/10/xml-exc-c14n#";

    // ClickOnce Authenticode namespaces
    private const string MsRelNs = "http://schemas.microsoft.com/windows/rel/2005/reldata";
    private const string RelNs = "urn:mpeg:mpeg21:2003:01-REL-R-NS";
    private const string AuthenticodeNs = "http://schemas.microsoft.com/windows/pki/2005/Authenticode";
    private const string AsmV1Ns = "urn:schemas-microsoft-com:asm.v1";
    private const string AsmV2Ns = "urn:schemas-microsoft-com:asm.v2";

    /// <summary>
    /// Signs a ClickOnce manifest file in place.
    /// Produces an XMLDSig signature with an embedded Authenticode publisher license,
    /// matching the structure that mage.exe generates.
    /// </summary>
    public static void SignManifest(string manifestPath, RSA rsa, X509Certificate2 certificate)
    {
        var doc = new XmlDocument();
        doc.PreserveWhitespace = true;
        doc.Load(manifestPath);

        // Remove any existing signature
        RemoveExistingSignature(doc);

        // Compute manifest hash for the Authenticode license
        var manifestHash = ComputeManifestHash(doc);

        // Build the Authenticode publisher license (signed independently)
        var licenseNode = CreateAuthenticodeLicense(doc, rsa, certificate, manifestHash);

        // Create the outer XMLDSig signature on the manifest
        var signedXml = new SignedXml(doc) { SigningKey = rsa };
        signedXml.SignedInfo!.CanonicalizationMethod = ExcC14NMethod;
        signedXml.SignedInfo.SignatureMethod = Sha256SignatureMethod;

        var reference = new Reference("")
        {
            DigestMethod = Sha256DigestMethod
        };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);

        // KeyInfo: Authenticode license, RSA public key, X509 certificate
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoNode(licenseNode));
        keyInfo.AddClause(new RSAKeyValue(rsa));
        keyInfo.AddClause(new KeyInfoX509Data(certificate));
        signedXml.KeyInfo = keyInfo;

        signedXml.ComputeSignature();

        var signatureElement = signedXml.GetXml();
        doc.DocumentElement!.AppendChild(doc.ImportNode(signatureElement, true));

        doc.Save(manifestPath);
    }

    /// <summary>
    /// Overload that includes the full certificate chain in X509Data.
    /// </summary>
    public static void SignManifest(
        string manifestPath,
        RSA rsa,
        X509Certificate2 signingCert,
        IEnumerable<X509Certificate2> certChain)
    {
        var doc = new XmlDocument();
        doc.PreserveWhitespace = true;
        doc.Load(manifestPath);

        RemoveExistingSignature(doc);

        var manifestHash = ComputeManifestHash(doc);
        var licenseNode = CreateAuthenticodeLicense(doc, rsa, signingCert, manifestHash);

        var signedXml = new SignedXml(doc) { SigningKey = rsa };
        signedXml.SignedInfo!.CanonicalizationMethod = ExcC14NMethod;
        signedXml.SignedInfo.SignatureMethod = Sha256SignatureMethod;

        var reference = new Reference("")
        {
            DigestMethod = Sha256DigestMethod
        };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);

        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoNode(licenseNode));
        keyInfo.AddClause(new RSAKeyValue(rsa));

        // Include the full certificate chain
        var x509Data = new KeyInfoX509Data();
        foreach (var cert in certChain)
        {
            x509Data.AddCertificate(cert);
        }
        keyInfo.AddClause(x509Data);
        signedXml.KeyInfo = keyInfo;

        signedXml.ComputeSignature();

        var signatureElement = signedXml.GetXml();
        doc.DocumentElement!.AppendChild(doc.ImportNode(signatureElement, true));

        doc.Save(manifestPath);
    }

    private static void RemoveExistingSignature(XmlDocument doc)
    {
        var nsMgr = new XmlNamespaceManager(doc.NameTable);
        nsMgr.AddNamespace("ds", SignatureNs);

        var signatureNodes = doc.DocumentElement?.SelectNodes("ds:Signature", nsMgr);
        if (signatureNodes != null)
        {
            foreach (XmlNode node in signatureNodes)
            {
                node.ParentNode?.RemoveChild(node);
            }
        }
    }

    /// <summary>
    /// Computes the SHA-256 hash of the manifest content (after signature removal).
    /// This hash is embedded in the Authenticode ManifestInformation element.
    /// </summary>
    private static string ComputeManifestHash(XmlDocument doc)
    {
        using var ms = new MemoryStream();
        doc.Save(ms);
        var hash = SHA256.HashData(ms.ToArray());
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Creates the Authenticode publisher license structure with its own XMLDSig signature.
    /// This is the msrel:RelData > r:license block that ClickOnce uses for publisher identity.
    /// The license itself is signed (inner signature), then embedded in the outer manifest signature's KeyInfo.
    /// </summary>
    private static XmlElement CreateAuthenticodeLicense(
        XmlDocument ownerDoc,
        RSA rsa,
        X509Certificate2 certificate,
        string manifestHash)
    {
        // Build the license in a separate document so we can sign it independently
        var licenseDoc = new XmlDocument();
        licenseDoc.PreserveWhitespace = true;

        var licenseElement = licenseDoc.CreateElement("r", "license", RelNs);
        licenseElement.SetAttribute("xmlns:as", AuthenticodeNs);
        licenseDoc.AppendChild(licenseElement);

        // <r:grant>
        var grantElement = licenseDoc.CreateElement("r", "grant", RelNs);
        licenseElement.AppendChild(grantElement);

        // <as:ManifestInformation Hash="..." Description="" Url="">
        var manifestInfoElement = licenseDoc.CreateElement("as", "ManifestInformation", AuthenticodeNs);
        manifestInfoElement.SetAttribute("Hash", manifestHash);
        manifestInfoElement.SetAttribute("Description", "");
        manifestInfoElement.SetAttribute("Url", "");
        grantElement.AppendChild(manifestInfoElement);

        // Copy <assemblyIdentity> from the manifest into the license
        CopyAssemblyIdentity(ownerDoc, licenseDoc, manifestInfoElement);

        // <as:SignedBy />
        grantElement.AppendChild(licenseDoc.CreateElement("as", "SignedBy", AuthenticodeNs));

        // <as:AuthenticodePublisher>
        var pubElement = licenseDoc.CreateElement("as", "AuthenticodePublisher", AuthenticodeNs);
        var subjectNameElement = licenseDoc.CreateElement("as", "X509SubjectName", AuthenticodeNs);
        subjectNameElement.InnerText = certificate.SubjectName.Name ?? "";
        pubElement.AppendChild(subjectNameElement);
        grantElement.AppendChild(pubElement);

        // <r:issuer> — will contain the license's own XMLDSig signature
        var issuerElement = licenseDoc.CreateElement("r", "issuer", RelNs);
        licenseElement.AppendChild(issuerElement);

        // Sign the license document
        var licenseSigner = new SignedXml(licenseDoc) { SigningKey = rsa };
        licenseSigner.SignedInfo!.CanonicalizationMethod = ExcC14NMethod;
        licenseSigner.SignedInfo.SignatureMethod = Sha256SignatureMethod;

        var licenseRef = new Reference("")
        {
            DigestMethod = Sha256DigestMethod
        };
        licenseRef.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        licenseSigner.AddReference(licenseRef);

        licenseSigner.ComputeSignature();

        var licenseSignatureXml = licenseSigner.GetXml();
        issuerElement.AppendChild(licenseDoc.ImportNode(licenseSignatureXml, true));

        // Wrap in <msrel:RelData> in the owner document's context
        var relDataElement = ownerDoc.CreateElement("msrel", "RelData", MsRelNs);
        relDataElement.AppendChild(ownerDoc.ImportNode(licenseElement, true));

        return relDataElement;
    }

    /// <summary>
    /// Copies the first assemblyIdentity element from the manifest into the license's
    /// ManifestInformation element, using the Authenticode namespace.
    /// </summary>
    private static void CopyAssemblyIdentity(
        XmlDocument sourceDoc,
        XmlDocument targetDoc,
        XmlElement parentElement)
    {
        var nsMgr = new XmlNamespaceManager(sourceDoc.NameTable);
        nsMgr.AddNamespace("asmv1", AsmV1Ns);
        nsMgr.AddNamespace("asmv2", AsmV2Ns);

        // ClickOnce manifests may use asmv1, asmv2, or no namespace for assemblyIdentity
        XmlNode? asmIdNode =
            sourceDoc.DocumentElement?.SelectSingleNode("asmv1:assemblyIdentity", nsMgr)
            ?? sourceDoc.DocumentElement?.SelectSingleNode("asmv2:assemblyIdentity", nsMgr)
            ?? sourceDoc.DocumentElement?.SelectSingleNode("assemblyIdentity");

        if (asmIdNode is XmlElement asmIdElement)
        {
            var newAsmId = targetDoc.CreateElement("as", "assemblyIdentity", AuthenticodeNs);
            foreach (XmlAttribute attr in asmIdElement.Attributes)
            {
                // Skip namespace declarations
                if (!attr.Name.StartsWith("xmlns", StringComparison.Ordinal))
                {
                    newAsmId.SetAttribute(attr.LocalName, attr.Value);
                }
            }
            parentElement.AppendChild(newAsmId);
        }
    }
}
