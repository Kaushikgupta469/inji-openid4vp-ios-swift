import Foundation
import CryptoKit

private let certificateHashPattern = "^[A-Za-z0-9_-]{43}\\z"

class X509HashPrefixAuthorizationRequestHandler: ClientIdPrefixBasedAuthorizationRequestHandler {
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
        super.className = String(describing: X509HashPrefixAuthorizationRequestHandler.self)
    }

    private var certificateHash: String {
        return extractClientIdPartOnly(clientId)
    }

    func clientIdPrefix() -> String {
        return ClientIdPrefix.x509Hash.rawValue
    }

    override func validateClientId() throws {
        guard walletConfig.clientIdPrefixesSupported.contains(.x509Hash) else {
            throw InvalidData(
                message: "client_id_prefix \(ClientIdPrefix.x509Hash.rawValue) is not supported by wallet",
                className: className
            )
        }
        guard certificateHash.range(of: certificateHashPattern, options: .regularExpression) != nil else {
            throw InvalidData(
                message: "client_id must be \(ClientIdPrefix.x509Hash.rawValue):<base64url-encoded SHA-256 hash of the leaf certificate>",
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

        guard Data(SHA256.hash(data: certificateChainBytes[0])).toBase64UrlEncoded() == certificateHash else {
            throw invalidRequestObject("Certificate hash mismatch: the SHA-256 hash of the leaf certificate in x5c does not match the hash in the client_id", className: className)
        }

        let certificateChain = try parseX5cCertificateChain(certificateChainBytes, className: className)

        return try validateX5cCertificateChain(
            algorithm: algorithm,
            leafCertificate: certificateChain[0],
            certificateChainBytes: certificateChainBytes,
            verifierTrustAnchors: walletConfig.verifierTrustAnchors,
            className: className
        )
    }

    func getWalletMetadata(walletConfig: WalletConfig) throws -> [String: Any] {
        try validateRequestObjectSigningAlgSupported(walletConfig, className: className)
        return try walletConfig.toWalletMetadata(specVersion: specVersion)
    }
}
