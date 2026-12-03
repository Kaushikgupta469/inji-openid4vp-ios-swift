import Foundation

public enum ClientIdPrefix: String, Codable, CaseIterable {
    case preRegistered = "pre-registered"
    case redirectUri = "redirect_uri"
    case decentralizedIdentifier = "decentralized_identifier"
    case x509Hash = "x509_hash"
    case x509SanDns = "x509_san_dns"

    public static func fromValue(_ value: String) -> ClientIdPrefix? {
        return ClientIdPrefix(rawValue: value)
    }

    static func toClientIdScheme(_ clientIdPrefix: ClientIdPrefix) throws -> String {
        switch clientIdPrefix {
        case .preRegistered:
            return ClientIdScheme.preRegistered.rawValue
        case .redirectUri:
            return ClientIdScheme.redirectUri.rawValue
        case .decentralizedIdentifier:
            return ClientIdScheme.did.rawValue
        case .x509SanDns:
            return ClientIdScheme.x509SanDns.rawValue
        case .x509Hash:
            throw InvalidData(
                message: "client_id_scheme is not supported for client_id_prefix \(ClientIdPrefix.x509Hash.rawValue)",
                className: String(describing: ClientIdPrefix.self)
            )
        }
    }
}

internal enum ClientIdScheme: String, Codable, CaseIterable {
    case preRegistered = "pre-registered"
    case redirectUri = "redirect_uri"
    case did = "did"
    case x509SanDns = "x509_san_dns"
    
    public static func fromValue(_ value: String) -> ClientIdScheme? {
        return ClientIdScheme(rawValue: value)
    }
}
