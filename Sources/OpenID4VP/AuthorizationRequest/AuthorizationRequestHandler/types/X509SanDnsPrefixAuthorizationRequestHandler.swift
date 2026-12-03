import Foundation
import X509

// A host name (RFC 1123): dot-separated labels of letters, digits and hyphens, at most 253 characters,
// with no scheme, port, path, wildcard or trailing dot
private let dnsNamePattern = "^(?=.{1,253}\\z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\z"

private let httpsScheme = "https"

/// `x509_san_dns` (OpenID4VP 1.0 §5.9.3, draft 23 §5.10.4): the client_id is a DNS name of the Verifier, which must
/// match a dNSName Subject Alternative Name of the leaf certificate in the `x5c` header of the signed request. The
/// request is verified with that certificate's key and its chain must validate to one of
/// `WalletConfig.verifierTrustAnchors`. The response_uri must be on the same DNS name (1.0 §8.2, draft 23 §7.2).
/// Both spec versions define this prefix with the same rules, so DCQL and Presentation Definition requests are accepted.
class X509SanDnsPrefixAuthorizationRequestHandler: ClientIdPrefixBasedAuthorizationRequestHandler {
    private var verifiedCertIdentity: CertIdentity?

    override init(clientId: String,
                  specVersion: SpecVersion,
                  authorizationRequestParameters: [String: Any],
                  walletConfig: WalletConfig,
                  setResponseDispatchInfo: @escaping (ResponseDispatchInfo) -> Void,
                  walletNonce: String,
                  networkManager: NetworkManaging) {
        super.init(clientId: clientId,
                   specVersion: specVersion,
                   authorizationRequestParameters: authorizationRequestParameters,
                   walletConfig: walletConfig,
                   setResponseDispatchInfo: setResponseDispatchInfo,
                   walletNonce: walletNonce,
                   networkManager: networkManager)
        delegate = self
        super.className = String(describing: X509SanDnsPrefixAuthorizationRequestHandler.self)
    }

    private var dnsName: String {
        return extractClientIdPartOnly(clientId)
    }

    func clientIdPrefix() -> String {
        return ClientIdPrefix.x509SanDns.rawValue
    }

    override func validateClientId() throws {
        guard walletConfig.clientIdPrefixesSupported.contains(.x509SanDns) else {
            throw InvalidData(
                message: "client_id_prefix \(ClientIdPrefix.x509SanDns.rawValue) is not supported by wallet",
                className: className
            )
        }
        guard dnsName.range(of: dnsNamePattern, options: .regularExpression) != nil else {
            throw InvalidData(
                message: "client_id must be \(ClientIdPrefix.x509SanDns.rawValue):<DNS name of the Verifier>",
                className: className
            )
        }
    }

    func isSignedRequestSupported() -> Bool {
        return true
    }

    func isUnsignedRequestSupported() -> Bool {
        return false
    }

    func extractPublicKey(algorithm: String, jwsHeader: [String: Any]) async throws -> PublicKeyType {
        let certificateChainBytes = try extractX5cCertificateChainBytes(jwsHeader, className: className)
        let certificateChain = try parseX5cCertificateChain(certificateChainBytes, className: className)
        let leafCertificate = certificateChain[0]

        try validateSubjectAlternativeNameMatchesDnsName(leafCertificate)

        let leafPublicKey = try validateX5cCertificateChain(
            algorithm: algorithm,
            leafCertificate: leafCertificate,
            certificateChainBytes: certificateChainBytes,
            verifierTrustAnchors: walletConfig.verifierTrustAnchors,
            className: className
        )
        verifiedCertIdentity = CertIdentity(leafCertificate: leafCertificate, verifiedDnsName: dnsName)
        return leafPublicKey
    }

    // Runs after the request is fetched and verified and before the response destination is set up, so no
    // response or error is ever sent to a response_uri on another host
    func validateClientAuthenticity() throws {
        guard let responseUri = getStringValue(authorizationRequestParameters[AuthorizationRequestFieldConstants.responseUri]) else {
            throw MissingInput(fieldPath: [AuthorizationRequestFieldConstants.responseUri], className: className, notifyVerifier: false)
        }
        // percentEncodedHost, so a percent-encoded host is compared as sent and does not match
        guard let responseUriComponents = URLComponents(string: responseUri),
              responseUriComponents.scheme?.lowercased() == httpsScheme,
              let responseUriHost = responseUriComponents.percentEncodedHost,
              responseUriHost.lowercased() == dnsName.lowercased() else {
            throw InvalidData(
                message: "\(AuthorizationRequestFieldConstants.responseUri) must be an https URI whose host is the client_id DNS name \(dnsName)",
                className: className,
                notifyVerifier: false
            )
        }
    }

    func certIdentity() -> CertIdentity? {
        return verifiedCertIdentity
    }

    func getWalletMetadata(walletConfig: WalletConfig) throws -> [String: Any] {
        try validateRequestObjectSigningAlgSupported(walletConfig, className: className)
        return try walletConfig.toWalletMetadata(specVersion: specVersion)
    }

    // Exact, case-insensitive match against dNSName entries only: no fallback to the subject commonName and no
    // wildcard matching. dnsName has no "*" (see dnsNamePattern), so a wildcard SAN entry never matches.
    private func validateSubjectAlternativeNameMatchesDnsName(_ leafCertificate: Certificate) throws {
        let subjectAlternativeNames: SubjectAlternativeNames?
        do {
            subjectAlternativeNames = try leafCertificate.extensions.subjectAlternativeNames
        } catch {
            throw invalidRequestObject("Subject Alternative Name extension of the leaf certificate in x5c could not be read", className: className)
        }
        let expectedDnsName = dnsName.lowercased()
        let hasMatchingDnsName = subjectAlternativeNames?.contains { generalName in
            if case .dnsName(let subjectAlternativeDnsName) = generalName {
                return subjectAlternativeDnsName.lowercased() == expectedDnsName
            }
            return false
        } ?? false
        guard hasMatchingDnsName else {
            throw invalidRequestObject(
                "No dNSName Subject Alternative Name of the leaf certificate in x5c matches the client_id DNS name \(dnsName)",
                className: className
            )
        }
    }
}
