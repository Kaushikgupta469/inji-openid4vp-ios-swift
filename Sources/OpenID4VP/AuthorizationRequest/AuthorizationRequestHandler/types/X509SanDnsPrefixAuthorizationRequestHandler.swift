import Foundation
import X509

private let dnsNamePattern = "^(?=.{1,253}\\z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\z"

private let httpsScheme = "https"

private let notHttpsErrorCode = "NOT_HTTPS"
private let responseUriHostMismatchErrorCode = "RESPONSE_URI_HOST_MISMATCH"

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

    func confirmSpecVersionIdentifiedFromRequest() -> Bool {
        return specVersion == .v1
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

    func validateClientAuthenticity() throws {
        guard let responseUri = getStringValue(authorizationRequestParameters[AuthorizationRequestFieldConstants.responseUri]) else {
            throw MissingInput(fieldPath: [AuthorizationRequestFieldConstants.responseUri], className: className, notifyVerifier: false)
        }
        guard let responseUriComponents = URLComponents(string: responseUri) else {
            throw invalidResponseUri(responseUri)
        }
        guard responseUriComponents.scheme?.lowercased() == httpsScheme else {
            throw responseUriError(
                "\(AuthorizationRequestFieldConstants.responseUri) must use HTTPS for \(ClientIdPrefix.x509SanDns.rawValue) client_id_scheme",
                code: notHttpsErrorCode
            )
        }
        let responseUriHost = responseUriComponents.percentEncodedHost.flatMap { $0.isEmpty ? nil : $0 }
        guard responseUriHost?.lowercased() == dnsName.lowercased() else {
            let message = "\(AuthorizationRequestFieldConstants.responseUri) host '\(responseUriHost ?? "null")' does not match client_id DNS name '\(dnsName)'"
            guard walletConfig.skipResponseUriHostMatch else {
                throw responseUriError(message, code: responseUriHostMismatchErrorCode)
            }
            OpenID4VPException.warn("\(message); continuing because skipResponseUriHostMatch is enabled", className: className)
            return
        }
    }

    override func createAuthorizationRequest() -> AuthorizationRequest {
        let authorizationRequest = super.createAuthorizationRequest()
        authorizationRequest.certIdentity = verifiedCertIdentity
        return authorizationRequest
    }

    func getWalletMetadata(walletConfig: WalletConfig) throws -> [String: Any] {
        try validateRequestObjectSigningAlgSupported(walletConfig, className: className)
        return try walletConfig.toWalletMetadata(specVersion: specVersion)
    }

    private func invalidResponseUri(_ responseUri: String) -> InvalidData {
        return responseUriError(
            "\(AuthorizationRequestFieldConstants.responseUri) is not a valid URI: \(responseUri)",
            code: responseUriHostMismatchErrorCode
        )
    }

    private func responseUriError(_ message: String, code: String) -> InvalidData {
        return InvalidData(message: message, className: className, code: code, notifyVerifier: false)
    }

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
