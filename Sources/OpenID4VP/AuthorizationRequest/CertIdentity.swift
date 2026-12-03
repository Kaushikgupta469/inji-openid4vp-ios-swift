import Foundation
import SwiftASN1
import X509

/// Identity of a Verifier, read from the leaf certificate of its `x5c` chain once that chain was validated.
/// Set on the `AuthorizationRequest` for the `x509_san_dns` Client Identifier Prefix, for the wallet to show the user.
public struct CertIdentity: Encodable, Equatable {
    /// The DNS name of the client_id, which matched a dNSName Subject Alternative Name of the leaf certificate
    public let verifiedDnsName: String
    /// First organizationName (O) of the leaf certificate subject
    public let organization: String?
    /// First commonName (CN) of the leaf certificate subject
    public let commonName: String?
    /// End of the leaf certificate validity period, ISO 8601 in UTC (for example 2027-06-01T00:00:00Z)
    public let validUntil: String

    enum CodingKeys: String, CodingKey {
        case verifiedDnsName = "verified_dns_name"
        case organization
        case commonName = "common_name"
        case validUntil = "valid_until"
    }

    public init(verifiedDnsName: String, organization: String?, commonName: String?, validUntil: String) {
        self.verifiedDnsName = verifiedDnsName
        self.organization = organization
        self.commonName = commonName
        self.validUntil = validUntil
    }

    init(leafCertificate: Certificate, verifiedDnsName: String) {
        self.init(
            verifiedDnsName: verifiedDnsName,
            organization: leafCertificate.subject.firstValue(of: ASN1ObjectIdentifier.RDNAttributeType.organizationName),
            commonName: leafCertificate.subject.firstValue(of: ASN1ObjectIdentifier.RDNAttributeType.commonName),
            validUntil: ISO8601DateFormatter().string(from: leafCertificate.notValidAfter)
        )
    }
}

private extension DistinguishedName {
    // Unescaped value of the first attribute of this type; nil when absent or not a string
    func firstValue(of attributeType: ASN1ObjectIdentifier) -> String? {
        for relativeDistinguishedName in self {
            for attribute in relativeDistinguishedName where attribute.type == attributeType {
                return String(attribute.value)
            }
        }
        return nil
    }
}
