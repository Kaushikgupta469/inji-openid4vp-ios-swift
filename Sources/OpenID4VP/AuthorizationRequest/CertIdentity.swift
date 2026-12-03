import Foundation
import SwiftASN1
import X509

public struct CertIdentity: Encodable, Equatable {
    public let verifiedDnsName: String
    public let organization: String?
    public let commonName: String?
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
    func firstValue(of attributeType: ASN1ObjectIdentifier) -> String? {
        for relativeDistinguishedName in self {
            for attribute in relativeDistinguishedName where attribute.type == attributeType {
                return String(attribute.value) ?? decodeBMPString(attribute.value)
            }
        }
        return nil
    }
}

private func decodeBMPString(_ value: RelativeDistinguishedName.Attribute.Value) -> String? {
    guard let bmpString = try? ASN1BMPString(asn1Any: ASN1Any(value)) else { return nil }
    return String(bytes: bmpString.bytes, encoding: .utf16BigEndian)
}
