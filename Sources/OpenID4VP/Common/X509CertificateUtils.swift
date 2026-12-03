import Foundation
import CryptoKit
import Security
import SwiftASN1
import X509

private let x5cHeaderParameter = "x5c"

func parseX509Certificate(_ der: Data) throws -> Certificate {
    return try Certificate(derEncoded: Array(der))
}

func decodeBase64IgnoringWhitespace(_ base64: String) -> Data? {
    return Data(base64Encoded: base64.filter { !$0.isWhitespace })
}

struct CertificationPathValidationFailure: LocalizedError {
    let reason: String

    var errorDescription: String? {
        return reason
    }
}

func validateCertificationPath(_ certificateChain: [Data], trustAnchors: [SecCertificate]) throws {
    let certificates = certificateChain.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    guard !certificates.isEmpty, certificates.count == certificateChain.count else {
        throw CertificationPathValidationFailure(reason: "A certificate in the chain could not be read")
    }
    var secTrust: SecTrust?
    let status = SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateBasicX509(), &secTrust)
    guard status == errSecSuccess, let trust = secTrust,
          SecTrustSetAnchorCertificates(trust, trustAnchors as CFArray) == errSecSuccess,
          SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
          SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess else {
        throw CertificationPathValidationFailure(reason: "Trust evaluation could not be set up")
    }
    var error: CFError?
    guard SecTrustEvaluateWithError(trust, &error) else {
        throw CertificationPathValidationFailure(
            reason: (error as Error?)?.localizedDescription ?? "The certificate chain is not trusted"
        )
    }
    if let trustAnchor = evaluatedCertificateChain(of: trust).last,
       SecCertificateCopyData(trustAnchor) as Data != certificateChain[0] {
        try validateTrustAnchorCanSignCertificates(trustAnchor)
    }
}

private func evaluatedCertificateChain(of trust: SecTrust) -> [SecCertificate] {
    if #available(iOS 15.0, macOS 12.0, *) {
        return SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []
    }
    return (0..<SecTrustGetCertificateCount(trust)).compactMap { SecTrustGetCertificateAtIndex(trust, $0) }
}

private func validateTrustAnchorCanSignCertificates(_ trustAnchor: SecCertificate) throws {
    guard let certificate = try? Certificate(derEncoded: Array(SecCertificateCopyData(trustAnchor) as Data)) else {
        throw CertificationPathValidationFailure(reason: "The trust anchor could not be read")
    }
    guard case .some(.isCertificateAuthority) = try? certificate.extensions.basicConstraints else {
        throw CertificationPathValidationFailure(reason: "Trust anchor \(certificate.subject) is not a CA certificate")
    }
    if let keyUsage = try? certificate.extensions.keyUsage, !keyUsage.keyCertSign {
        throw CertificationPathValidationFailure(
            reason: "Key usage of trust anchor \(certificate.subject) does not allow keyCertSign"
        )
    }
}

// MARK: - x5c certificate chain of a signed Authorization Request
// Shared by the X.509 Client Identifier Prefixes (x509_hash, x509_san_dns). Each prefix binds its client_id to the
// leaf certificate in its own way; the leaf key, validity period, key usage and trust chain are checked the same way.

/// DER bytes of each `x5c` entry, leaf first
func extractX5cCertificateChainBytes(_ jwsHeader: [String: Any], className: String) throws -> [Data] {
    guard let certificateChain = jwsHeader[x5cHeaderParameter] as? [Any], !certificateChain.isEmpty else {
        throw invalidRequestObject("x5c certificate chain is missing in the JWS header", className: className)
    }
    return try certificateChain.enumerated().map { (index, certificate) -> Data in
        guard let certificate = certificate as? String, !certificate.isEmpty,
              let certificateBytes = Data(base64Encoded: certificate) else {
            throw invalidRequestObject("x5c[\(index)] must be a base64-encoded DER X.509 certificate", className: className)
        }
        return certificateBytes
    }
}

func parseX5cCertificateChain(_ certificateChainBytes: [Data], className: String) throws -> [Certificate] {
    return try certificateChainBytes.enumerated().map { (index, certificateBytes) -> Certificate in
        do {
            return try parseX509Certificate(certificateBytes)
        } catch {
            throw invalidRequestObject("x5c[\(index)] is not a valid DER-encoded X.509 certificate", className: className)
        }
    }
}

/// Returns the leaf public key for `algorithm` once the leaf is valid now, allows digitalSignature and the
/// chain validates to one of `verifierTrustAnchors`
func validateX5cCertificateChain(
    algorithm: String,
    leafCertificate: Certificate,
    certificateChainBytes: [Data],
    verifierTrustAnchors: [String],
    className: String
) throws -> PublicKeyType {
    let leafKey = try leafPublicKey(of: leafCertificate, matching: algorithm, className: className)
    try validateLeafValidityPeriod(leafCertificate, className: className)
    try validateLeafKeyUsage(leafCertificate, className: className)
    try validateX5cTrustChain(certificateChainBytes, verifierTrustAnchors: verifierTrustAnchors, className: className)
    return leafKey
}

func invalidRequestObject(_ message: String, className: String, notifyVerifier: Bool = true) -> InvalidData {
    return InvalidData(message: message, className: className, code: OpenID4VPErrorCodes.invalidRequestObject, notifyVerifier: notifyVerifier)
}

private func leafPublicKey(of certificate: Certificate, matching algorithm: String, className: String) throws -> PublicKeyType {
    switch algorithm {
    case SignatureAlgorithm.es256.rawValue:
        if let p256PublicKey = P256.Signing.PublicKey(certificate.publicKey),
           let secKey = createSecKey(from: p256PublicKey.x963Representation) {
            return .secKey(secKey)
        }
    case SignatureAlgorithm.edDsa.rawValue:
        if let ed25519PublicKey = Curve25519.Signing.PublicKey(certificate.publicKey) {
            return .ed25519(ed25519PublicKey)
        }
    default:
        break
    }
    throw invalidRequestObject("Signing algorithm \(algorithm) does not match the leaf certificate key", className: className)
}

private func validateLeafValidityPeriod(_ certificate: Certificate, className: String) throws {
    let now = Date()
    if now > certificate.notValidAfter {
        throw invalidRequestObject("Leaf certificate in x5c has expired", className: className)
    }
    if now < certificate.notValidBefore {
        throw invalidRequestObject("Leaf certificate in x5c is not yet valid", className: className)
    }
}

private func validateLeafKeyUsage(_ certificate: Certificate, className: String) throws {
    let keyUsage: KeyUsage?
    do {
        keyUsage = try certificate.extensions.keyUsage
    } catch {
        throw invalidRequestObject("Key usage of the leaf certificate in x5c could not be read", className: className)
    }
    if let keyUsage = keyUsage, !keyUsage.digitalSignature {
        throw invalidRequestObject("Key usage of the leaf certificate in x5c does not allow digitalSignature", className: className)
    }
}

private func validateX5cTrustChain(_ certificateChainBytes: [Data], verifierTrustAnchors: [String], className: String) throws {
    let trustAnchors = try parseVerifierTrustAnchors(verifierTrustAnchors, className: className)
    if trustAnchors.isEmpty {
        throw invalidRequestObject("No trust anchors are configured to validate the x5c certificate chain", className: className, notifyVerifier: false)
    }
    do {
        try validateCertificationPath(certificateChainBytes, trustAnchors: trustAnchors)
    } catch {
        throw invalidRequestObject("x5c certificate chain is not trusted: \(error.localizedDescription)", className: className)
    }
}

private func parseVerifierTrustAnchors(_ verifierTrustAnchors: [String], className: String) throws -> [SecCertificate] {
    return try verifierTrustAnchors.enumerated().map { (index, trustAnchor) -> SecCertificate in
        guard let trustAnchorBytes = decodeBase64IgnoringWhitespace(trustAnchor),
              let certificate = SecCertificateCreateWithData(nil, trustAnchorBytes as CFData) else {
            throw invalidRequestObject(
                "verifierTrustAnchors[\(index)] in the wallet configuration is not a base64-encoded DER X.509 certificate",
                className: className,
                notifyVerifier: false
            )
        }
        return certificate
    }
}
