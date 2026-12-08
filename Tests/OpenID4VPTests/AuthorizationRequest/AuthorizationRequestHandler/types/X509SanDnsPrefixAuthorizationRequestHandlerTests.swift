import Foundation
import CryptoKit
import SwiftASN1
import X509
import XCTest
@testable import OpenID4VP

private let verifierDnsName = "verifier.example.com"
private let verifierClientId = "x509_san_dns:verifier.example.com"
private let verifierResponseUri = "https://verifier.example.com/response-uri"
private let sanDnsRequestUriString = "https://verifier.example.com/verifier/get-auth-request-obj"
private let sanMismatchMessage = "No dNSName Subject Alternative Name of the leaf certificate in x5c matches the client_id DNS name verifier.example.com"
private let notHttpsResponseUriMessage = "response_uri must use HTTPS for x509_san_dns client_id_scheme"
private let notHttpsErrorCode = "NOT_HTTPS"
private let responseUriHostMismatchErrorCode = "RESPONSE_URI_HOST_MISMATCH"

private func responseUriHostMismatchMessage(_ host: String) -> String {
    return "response_uri host '\(host)' does not match client_id DNS name 'verifier.example.com'"
}

class X509SanDnsPrefixAuthorizationRequestHandlerTests: XCTestCase {
    let mockNetworkManager: MockNetworkManager! = MockNetworkManager()
    let mockSetResponseDispatchInfo: (ResponseDispatchInfo) -> Void = { _ in }
    let walletNonce = "qPmxiNFCR3QTm19POc8u"
    let verifier = createSanDnsVerifierCredential()

    private var walletConfig: WalletConfig!

    override func setUpWithError() throws {
        walletConfig = makeWalletConfig()
    }

    override func tearDownWithError() throws {
        mockNetworkManager.clearResponses()
    }

    func testShouldProcessAValidRequestPassedByValue() async throws {
        let authorizationRequest = try await createHandler(requestByValue()).handle()

        XCTAssertTrue(authorizationRequest is AuthorizationDcqlRequest)
        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
        XCTAssertEqual(verifierResponseUri, authorizationRequest.responseUri)
    }

    func testShouldProcessAValidRequestPassedByReferenceWithRequestUriMethodPost() async throws {
        mockNetworkManager.setMockResponse(
            for: sanDnsRequestUriString,
            responseBody: signedRequestObject(payload: requestObjectPayload(walletNonce: walletNonce))
        )
        let parameters: [String: Any] = [
            AuthorizationRequestFieldConstants.clientId: verifierClientId,
            AuthorizationRequestFieldConstants.requestUri: sanDnsRequestUriString,
            AuthorizationRequestFieldConstants.requestUriMethod: "post"
        ]

        let authorizationRequest = try await createHandler(parameters).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
        let requestBody = mockNetworkManager.recordedRequests[sanDnsRequestUriString]?.requestBody
        XCTAssertEqual(walletNonce, requestBody?["wallet_nonce"])
        let walletMetadata = try XCTUnwrap(requestBody?["wallet_metadata"])
        XCTAssertTrue(walletMetadata.contains("\"client_id_prefixes_supported\":[\"x509_san_dns\"]"), walletMetadata)
        XCTAssertTrue(walletMetadata.contains("\"request_object_signing_alg_values_supported\":[\"ES256\",\"EdDSA\"]"), walletMetadata)
    }

    func testShouldProcessAValidRequestSignedWithEdDSAByAnEd25519LeafCertificate() async throws {
        let ed25519Verifier = createSanDnsVerifierCredential(keyType: .ed25519)

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: ed25519Verifier, alg: "EdDSA"))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldRouteAnX509SanDnsClientIdReceivedInTheAuthorizationRequestUrlToThisHandler() async throws {
        let encodedClientId = verifierClientId.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let authorizationRequestUrl = "openid4vp://authorize?client_id=\(encodedClientId)&request=\(signedRequestObject())"

        let authorizationRequest = try await AuthorizationRequest.validateAndCreateAuthorizationRequest(
            urlEncodedAuthorizationRequest: authorizationRequestUrl,
            walletConfig: walletConfig,
            setResponseDispatchInfo: mockSetResponseDispatchInfo,
            walletNonce: walletNonce,
            networkManager: mockNetworkManager
        )

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
        XCTAssertEqual(verifierDnsName, authorizationRequest.certIdentity?.verifiedDnsName)
    }

    func testShouldAcceptALeafCertificateIssuedByAnIntermediateCAThatChainsToTheTrustAnchor() async throws {
        let intermediateIssuedVerifier = createSanDnsVerifierCredential(issuer: X509HashTestData.intermediateCertificateAuthority)

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: intermediateIssuedVerifier))
        ).handle()

        XCTAssertEqual(2, intermediateIssuedVerifier.x5c.count)
        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldProcessADraft23RequestWithPresentationDefinition() async throws {
        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(payload: draft23RequestObjectPayload()))
        ).handle()

        let presentationExchangeRequest = try XCTUnwrap(authorizationRequest as? AuthorizationPresentationExchangeRequest)
        XCTAssertEqual("vp_presentation_definition", presentationExchangeRequest.presentationDefinition.id)
        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
        XCTAssertEqual(verifierDnsName, authorizationRequest.certIdentity?.verifiedDnsName)
    }

    func testShouldSetTheCertIdentityFromTheLeafCertificate() async throws {
        let validUntil = try XCTUnwrap(ISO8601DateFormatter().date(from: "2046-01-01T00:00:00Z"))
        let credential = createSanDnsVerifierCredential(
            organization: "Demo Bank",
            commonName: "Demo Verifier",
            notValidAfter: validUntil
        )

        let authorizationRequest = try await createHandler(requestByValue(signedRequestObject(credential: credential))).handle()

        XCTAssertEqual(
            CertIdentity(
                verifiedDnsName: verifierDnsName,
                organization: "Demo Bank",
                commonName: "Demo Verifier",
                validUntil: "2046-01-01T00:00:00Z"
            ),
            authorizationRequest.certIdentity
        )
    }

    func testShouldReadABMPStringOrganizationAndCommonNameIntoTheCertIdentity() throws {
        let privateKey = P256.Signing.PrivateKey()
        let bmpOrganization: ASN1BMPString = "Bürger Bank"
        let bmpCommonName: ASN1BMPString = "Prüfer"
        let subject = try DistinguishedName([
            RelativeDistinguishedName.Attribute(
                type: ASN1ObjectIdentifier.RDNAttributeType.organizationName,
                value: .init(asn1Any: try ASN1Any(erasing: bmpOrganization))
            ),
            RelativeDistinguishedName.Attribute(
                type: ASN1ObjectIdentifier.RDNAttributeType.commonName,
                value: .init(asn1Any: try ASN1Any(erasing: bmpCommonName))
            )
        ])
        let certificate = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: .init(privateKey.publicKey),
            notValidBefore: Date() - X509HashTestData.dayInSeconds,
            notValidAfter: Date() + 365 * X509HashTestData.dayInSeconds,
            issuer: subject,
            subject: subject,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
            },
            issuerPrivateKey: .init(privateKey)
        )
        var serializer = DER.Serializer()
        try serializer.serialize(certificate)
        let parsedCertificate = try Certificate(derEncoded: serializer.serializedBytes)

        let certIdentity = CertIdentity(leafCertificate: parsedCertificate, verifiedDnsName: verifierDnsName)

        XCTAssertEqual("Bürger Bank", certIdentity.organization)
        XCTAssertEqual("Prüfer", certIdentity.commonName)
    }

    func testShouldEncodeTheCertIdentityInTheAuthorizationRequestJsonWithSnakeCaseKeys() async throws {
        let authorizationRequest = try await createHandler(requestByValue()).handle()

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(authorizationRequest)) as? [String: Any])

        XCTAssertNotNil(json["dcql_query"])
        let certIdentity = try XCTUnwrap(json["cert_identity"] as? [String: Any])
        XCTAssertEqual(["common_name", "organization", "valid_until", "verified_dns_name"], certIdentity.keys.sorted())
        XCTAssertEqual(verifierDnsName, certIdentity["verified_dns_name"] as? String)
        XCTAssertEqual("Demo Bank", certIdentity["organization"] as? String)
        XCTAssertEqual("Demo Verifier", certIdentity["common_name"] as? String)
    }

    func testShouldLeaveCertIdentityFieldsOutOfTheJsonWhenTheSubjectHasNoOrganizationOrCommonName() throws {
        let certIdentity = CertIdentity(verifiedDnsName: verifierDnsName, organization: nil, commonName: nil, validUntil: "2046-01-01T00:00:00Z")

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(certIdentity)) as? [String: Any])

        XCTAssertEqual(["valid_until", "verified_dns_name"], json.keys.sorted())
    }

    func testShouldRejectTheRequestWhenX509SanDnsIsNotSupportedByTheWallet() async {
        walletConfig = makeWalletConfig(clientIdPrefixesSupported: [.x509Hash])

        await XCTAssertAsyncThrowsError(try await createHandler(requestByValue()).handle()) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "client_id_prefix x509_san_dns is not supported by wallet",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequest)
        }
    }

    func testShouldRejectAClientIdWhoseValueIsNotADnsName() async {
        let malformedClientIds = [
            "x509_san_dns:",
            "x509_san_dns:https://verifier.example.com",
            "x509_san_dns:verifier.example.com:443",
            "x509_san_dns:verifier.example.com/response-uri",
            "x509_san_dns:user@verifier.example.com",
            "x509_san_dns:*.example.com",
            "x509_san_dns:verifier.example.com.",
            "x509_san_dns:-verifier.example.com",
            "x509_san_dns:verifier..example.com",
            "x509_san_dns:verifier example.com",
            "x509_san_dns:verifier.example.com\n",
            "x509_san_dns:\(String(repeating: "a", count: 64)).example.com"
        ]

        for clientId in malformedClientIds {
            await XCTAssertAsyncThrowsError(
                try await createHandler(requestByValue(signedRequestObject(clientId: clientId), clientId: clientId)).handle()
            ) { error in
                assertOpenID4VPException(error,
                                         expectedMessage: "client_id must be x509_san_dns:<DNS name of the Verifier>",
                                         expectedCode: OpenID4VPErrorCodes.invalidRequest)
            }
        }
    }

    func testShouldRejectAnUnsignedRequest() async {
        await XCTAssertAsyncThrowsError(
            try await createHandler([AuthorizationRequestFieldConstants.clientId: verifierClientId]).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "unsigned request is not supported for given client_id_prefix - x509_san_dns",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequest)
        }
    }

    func testShouldRejectTheRequestWhenTheClientIdInTheRequestObjectDiffersFromTheOneReceived() async {
        let payload = requestObjectPayload(clientId: "x509_san_dns:other.example.com")

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: payload))).handle()
        ) { error in
            XCTAssertTrue(error is MismatchingClientIDInRequest, "\(error)")
        }
    }

    func testShouldRejectADraft23RequestWhoseResponseUriIsNotOnTheDnsName() async {
        let payload = draft23RequestObjectPayload(responseUri: "https://attacker.com/response-uri")

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: payload))).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: responseUriHostMismatchMessage("attacker.com"),
                                     expectedCode: responseUriHostMismatchErrorCode)
            XCTAssertEqual((error as? OpenID4VPException)?.notifyVerifier, false)
        }
    }

    func testShouldMatchTheSubjectAlternativeNameCaseInsensitively() async throws {
        let mixedCaseSanVerifier = createSanDnsVerifierCredential(dnsNames: ["Verifier.Example.COM"])

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: mixedCaseSanVerifier))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldAcceptALeafCertificateWithSeveralDnsNamesWhenOneOfThemMatches() async throws {
        let multiNameVerifier = createSanDnsVerifierCredential(dnsNames: ["verifier.example.org", verifierDnsName, "api.example.com"])

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: multiNameVerifier))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldAcceptAWildcardSubjectAlternativeNameWhenAnotherDnsNameMatchesExactly() async throws {
        let wildcardAndExactVerifier = createSanDnsVerifierCredential(dnsNames: ["*.example.com", verifierDnsName])

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: wildcardAndExactVerifier))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldRejectALeafCertificateWhoseDnsNamesDoNotMatchTheClientId() async {
        let otherDomainVerifier = createSanDnsVerifierCredential(
            dnsNames: ["other.example.com", "verifier.example.com.attacker.com", "attacker-verifier.example.com", "example.com"]
        )

        await assertRequestObjectRejected(signedRequestObject(credential: otherDomainVerifier), expectedMessage: sanMismatchMessage)
    }

    func testShouldNotMatchTheCommonNameWhenTheLeafCertificateHasNoSubjectAlternativeName() async {
        let commonNameOnlyVerifier = X509HashTestData.createVerifierCredential(commonName: verifierDnsName)

        await assertRequestObjectRejected(signedRequestObject(credential: commonNameOnlyVerifier), expectedMessage: sanMismatchMessage)
    }

    func testShouldNotMatchAWildcardSubjectAlternativeName() async {
        let wildcardVerifier = createSanDnsVerifierCredential(dnsNames: ["*.example.com"])

        await assertRequestObjectRejected(signedRequestObject(credential: wildcardVerifier), expectedMessage: sanMismatchMessage)
    }

    func testShouldNotMatchSubjectAlternativeNamesOtherThanDnsName() async {
        let nonDnsSanVerifier = X509HashTestData.createVerifierCredential(
            subjectAlternativeNames: SubjectAlternativeNames([
                GeneralName.uniformResourceIdentifier("https://verifier.example.com"),
                GeneralName.rfc822Name("admin@verifier.example.com")
            ])
        )

        await assertRequestObjectRejected(signedRequestObject(credential: nonDnsSanVerifier), expectedMessage: sanMismatchMessage)
    }

    func testShouldRejectALeafCertificateWhoseSubjectAlternativeNameExtensionCannotBeRead() async throws {
        let privateKey = P256.Signing.PrivateKey()
        let issuer = X509HashTestData.rootCertificateAuthority
        let unreadableSubjectAlternativeNames = Certificate.Extension(
            oid: ASN1ObjectIdentifier.X509ExtensionID.subjectAlternativeName,
            critical: false,
            value: [0x05, 0x00]
        )
        let certificate = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: .init(privateKey.publicKey),
            notValidBefore: Date() - X509HashTestData.dayInSeconds,
            notValidAfter: Date() + 365 * X509HashTestData.dayInSeconds,
            issuer: issuer.certificate.subject,
            subject: try DistinguishedName { CommonName(verifierDnsName) },
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions([unreadableSubjectAlternativeNames]),
            issuerPrivateKey: .init(issuer.privateKey)
        )
        let unreadableSanVerifier = X509VerifierCredential(certificate: certificate, signingKey: .p256(privateKey), intermediateCertificates: [])

        await assertRequestObjectRejected(
            signedRequestObject(credential: unreadableSanVerifier),
            expectedMessage: "Subject Alternative Name extension of the leaf certificate in x5c could not be read"
        )
    }

    func testShouldAcceptAResponseUriOnTheDnsNameWithAPortOrInAnotherCase() async throws {
        for responseUri in ["https://verifier.example.com:8443/response-uri", "https://Verifier.Example.COM/response-uri"] {
            let authorizationRequest = try await createHandler(
                requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUri)))
            ).handle()

            XCTAssertEqual(responseUri, authorizationRequest.responseUri)
        }
    }

    func testShouldRejectAResponseUriThatIsNotHttps() async {
        for responseUri in ["http://verifier.example.com/response-uri", "verifier.example.com/response-uri"] {
            await XCTAssertAsyncThrowsError(
                try await createHandler(requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUri)))).handle(),
                responseUri
            ) { error in
                assertOpenID4VPException(error, expectedMessage: notHttpsResponseUriMessage, expectedCode: notHttpsErrorCode)
                XCTAssertEqual((error as? OpenID4VPException)?.notifyVerifier, false, responseUri)
            }
        }
    }

    func testShouldRejectAResponseUriWhoseHostIsNotTheDnsName() async {
        let otherHostResponseUris = [
            "https://attacker.com/response-uri",
            "https://api.verifier.example.com/response-uri",
            "https://verifier.example.com.attacker.com/response-uri",
            "https://verifier.example.com@attacker.com/response-uri",
            "https://attacker.com/verifier.example.com",
            "https://verifier%2Eexample.com/response-uri",
            "https:///response-uri"
        ]

        for responseUri in otherHostResponseUris {
            await XCTAssertAsyncThrowsError(
                try await createHandler(requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUri)))).handle(),
                responseUri
            ) { error in
                let exception = error as? OpenID4VPException
                XCTAssertEqual(exception?.errorCode, responseUriHostMismatchErrorCode, responseUri)
                XCTAssertEqual(exception?.notifyVerifier, false, responseUri)
            }
        }
    }

    func testShouldNameTheResponseUriHostThatDoesNotMatchTheDnsName() async {
        let payload = requestObjectPayload(responseUri: "https://api.verifier.example.com/response-uri")

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: payload))).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: responseUriHostMismatchMessage("api.verifier.example.com"),
                                     expectedCode: responseUriHostMismatchErrorCode)
        }
    }

    func testShouldReportAnHttpsResponseUriWithoutAHostAsAHostMismatch() async {
        let responseUri = "https:///response-uri"

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUri)))).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: responseUriHostMismatchMessage("null"),
                                     expectedCode: responseUriHostMismatchErrorCode)
            XCTAssertEqual((error as? OpenID4VPException)?.notifyVerifier, false)
        }
    }

    func testShouldRejectARequestWithoutAResponseUri() async {
        var payload = requestObjectPayload()
        payload.removeValue(forKey: AuthorizationRequestFieldConstants.responseUri)

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: payload))).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "Missing Input: response_uri param is required",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequest)
            XCTAssertEqual((error as? OpenID4VPException)?.notifyVerifier, false)
        }
    }

    func testShouldNotSetUpTheResponseDestinationWhenTheResponseUriIsNotOnTheDnsName() async {
        let dispatchInfoRecorder = ResponseDispatchInfoRecorder()
        let payload = requestObjectPayload(responseUri: "https://attacker.com/response-uri")
        let handler = createHandler(
            requestByValue(signedRequestObject(payload: payload)),
            setResponseDispatchInfo: dispatchInfoRecorder.record
        )

        await XCTAssertAsyncThrowsError(try await handler.handle())

        XCTAssertTrue(dispatchInfoRecorder.dispatchInfos.isEmpty)
    }

    func testShouldNotSendAnErrorToAResponseUriThatIsNotOnTheDnsName() async {
        let attackerResponseUri = "https://attacker.com/response-uri"
        let request = signedRequestObject(payload: requestObjectPayload(responseUri: attackerResponseUri))
        let encodedClientId = verifierClientId.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let openID4VP = OpenID4VP(traceabilityId: "x509-san-dns-test", networkManager: mockNetworkManager, walletConfig: walletConfig)

        await XCTAssertAsyncThrowsError(
            try await openID4VP.authenticateVerifier(urlEncodedAuthorizationRequest: "openid4vp://authorize?client_id=\(encodedClientId)&request=\(request)")
        )

        XCTAssertNil(mockNetworkManager.recordedRequests[attackerResponseUri])
    }

    func testShouldAcceptAResponseUriOnAnotherHostWhenTheHostMatchIsSkipped() async throws {
        walletConfig = makeWalletConfig(skipResponseUriHostMatch: true)
        let otherHostResponseUri = "https://verify.dev.example.org/response-uri"

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: otherHostResponseUri)))
        ).handle()

        XCTAssertEqual(otherHostResponseUri, authorizationRequest.responseUri)
        XCTAssertEqual(verifierDnsName, authorizationRequest.certIdentity?.verifiedDnsName)
    }

    func testShouldLetTheResponseUriValidationRejectAnHttpsResponseUriWithoutAHostWhenTheHostMatchIsSkipped() async {
        walletConfig = makeWalletConfig(skipResponseUriHostMatch: true)
        let responseUriWithoutAHost = "https:///response-uri"

        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUriWithoutAHost)))).handle()
        ) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "response_uri data is not valid",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequest)
        }
    }

    func testShouldStillRejectAResponseUriThatIsNotHttpsWhenTheHostMatchIsSkipped() async {
        walletConfig = makeWalletConfig(skipResponseUriHostMatch: true)

        let rejectedResponseUris = [
            "http://verify.dev.example.org/response-uri",
            "verify.dev.example.org/response-uri"
        ]

        for responseUri in rejectedResponseUris {
            await XCTAssertAsyncThrowsError(
                try await createHandler(requestByValue(signedRequestObject(payload: requestObjectPayload(responseUri: responseUri)))).handle(),
                responseUri
            ) { error in
                let exception = error as? OpenID4VPException
                XCTAssertEqual(exception?.errorCode, notHttpsErrorCode, responseUri)
                XCTAssertEqual(exception?.notifyVerifier, false, responseUri)
            }
        }
    }

    func testShouldStillRejectALeafCertificateWhoseDnsNamesDoNotMatchTheClientIdWhenTheHostMatchIsSkipped() async {
        walletConfig = makeWalletConfig(skipResponseUriHostMatch: true)
        let otherDomainVerifier = createSanDnsVerifierCredential(dnsNames: ["other.example.com"])

        await assertRequestObjectRejected(signedRequestObject(credential: otherDomainVerifier), expectedMessage: sanMismatchMessage)
    }

    func testShouldRejectASelfSignedLeafCertificateForTheDnsNameThatIsNotATrustAnchor() async throws {
        let selfSignedVerifier = try createSelfSignedSanDnsVerifierCredential()

        await assertRequestObjectRejectedAsUntrusted(signedRequestObject(credential: selfSignedVerifier))
    }

    func testShouldAcceptASelfSignedLeafCertificateForTheDnsNameThatIsConfiguredAsATrustAnchor() async throws {
        let selfSignedVerifier = try createSelfSignedSanDnsVerifierCredential()
        walletConfig = makeWalletConfig(verifierTrustAnchors: [selfSignedVerifier.x5cEntry])

        let authorizationRequest = try await createHandler(requestByValue(signedRequestObject(credential: selfSignedVerifier))).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
        XCTAssertEqual(verifierDnsName, authorizationRequest.certIdentity?.verifiedDnsName)
    }

    func testShouldRejectAnUntrustedCertificateBeforeVerifyingTheRequestObjectSignature() async {
        let untrustedCertificateAuthority = X509HashTestData.createCertificateAuthority(commonName: "Other Root CA")
        let untrustedVerifier = createSanDnsVerifierCredential(issuer: untrustedCertificateAuthority)

        await assertRequestObjectRejectedAsUntrusted(
            signedRequestObject(credential: untrustedVerifier, signingKey: .p256(P256.Signing.PrivateKey()))
        )
    }

    func testShouldRejectALeafCertificateIssuedByACAThatIsNotATrustAnchor() async {
        let untrustedCertificateAuthority = X509HashTestData.createCertificateAuthority(
            commonName: "Other Root CA",
            organization: "Other Trust Services"
        )
        let untrustedVerifier = createSanDnsVerifierCredential(issuer: untrustedCertificateAuthority)

        await assertRequestObjectRejectedAsUntrusted(signedRequestObject(credential: untrustedVerifier))
    }

    func testShouldRejectTheRequestWhenNoTrustAnchorsAreConfiguredWithoutNotifyingTheVerifier() async {
        walletConfig = makeWalletConfig(verifierTrustAnchors: [])

        await XCTAssertAsyncThrowsError(try await createHandler(requestByValue()).handle()) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "Request URI response validation failed - No trust anchors are configured to validate the x5c certificate chain",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequestObject)
            XCTAssertEqual((error as? OpenID4VPException)?.notifyVerifier, false)
        }
    }

    func testShouldRejectTheRequestWhenTheLeafCertificateHasExpired() async {
        let expiredVerifier = createSanDnsVerifierCredential(
            notValidBefore: Date() - 10 * X509HashTestData.dayInSeconds,
            notValidAfter: Date() - X509HashTestData.dayInSeconds
        )

        await assertRequestObjectRejected(signedRequestObject(credential: expiredVerifier), expectedMessage: "Leaf certificate in x5c has expired")
    }

    func testShouldRejectTheRequestWhenTheLeafCertificateIsNotYetValid() async {
        let notYetValidVerifier = createSanDnsVerifierCredential(
            notValidBefore: Date() + X509HashTestData.dayInSeconds,
            notValidAfter: Date() + 10 * X509HashTestData.dayInSeconds
        )

        await assertRequestObjectRejected(signedRequestObject(credential: notYetValidVerifier), expectedMessage: "Leaf certificate in x5c is not yet valid")
    }

    func testShouldRejectALeafCertificateWhoseKeyUsageDoesNotAllowDigitalSignature() async {
        let keyEnciphermentVerifier = createSanDnsVerifierCredential(keyUsage: KeyUsage(keyEncipherment: true))

        await assertRequestObjectRejected(
            signedRequestObject(credential: keyEnciphermentVerifier),
            expectedMessage: "Key usage of the leaf certificate in x5c does not allow digitalSignature"
        )
    }

    func testShouldAcceptALeafCertificateWithoutAKeyUsageExtension() async throws {
        let verifierWithoutKeyUsage = createSanDnsVerifierCredential(keyUsage: nil)

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: verifierWithoutKeyUsage))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldAcceptALeafCertificateWhoseKeyUsageAllowsDigitalSignatureAmongOthers() async throws {
        let multiUseVerifier = createSanDnsVerifierCredential(keyUsage: KeyUsage(digitalSignature: true, keyEncipherment: true))

        let authorizationRequest = try await createHandler(
            requestByValue(signedRequestObject(credential: multiUseVerifier))
        ).handle()

        XCTAssertEqual(verifierClientId, authorizationRequest.clientId)
    }

    func testShouldRejectTheRequestWhenX5cIsMissing() async {
        var header = X509HashTestData.requestObjectHeader(verifier)
        header.removeValue(forKey: "x5c")

        await assertRequestObjectRejected(signedRequestObject(header: header), expectedMessage: "x5c certificate chain is missing in the JWS header")
    }

    func testShouldRejectTheRequestWhenX5cLeafIsNotACertificate() async {
        var header = X509HashTestData.requestObjectHeader(verifier)
        header["x5c"] = [Data("not a certificate".utf8).base64EncodedString()]

        await assertRequestObjectRejected(signedRequestObject(header: header), expectedMessage: "x5c[0] is not a valid DER-encoded X.509 certificate")
    }

    func testShouldRejectTheRequestWhenItIsNotSignedWithTheLeafCertificateKey() async {
        await XCTAssertAsyncThrowsError(
            try await createHandler(requestByValue(signedRequestObject(signingKey: .p256(P256.Signing.PrivateKey())))).handle()
        ) { error in
            let exception = error as? OpenID4VPException
            XCTAssertEqual(OpenID4VPErrorCodes.invalidRequestObject, exception?.errorCode)
            XCTAssertTrue(exception?.message.hasPrefix("Request URI response validation failed - ") == true, "\(error)")
        }
    }

    func testShouldRejectTheRequestWhenAlgDoesNotMatchTheLeafCertificateKey() async {
        await assertRequestObjectRejected(
            signedRequestObject(alg: "EdDSA"),
            expectedMessage: "Signing algorithm EdDSA does not match the leaf certificate key"
        )
    }

    func testShouldRejectTheRequestWhenItClaimsES256ButTheLeafCertificateKeyIsEd25519() async {
        let ed25519Verifier = createSanDnsVerifierCredential(keyType: .ed25519)

        await assertRequestObjectRejected(
            signedRequestObject(credential: ed25519Verifier, alg: "ES256"),
            expectedMessage: "Signing algorithm ES256 does not match the leaf certificate key"
        )
    }

    func testGetWalletMetadataShouldListX509SanDnsAndTheSupportedRequestObjectSigningAlgorithms() throws {
        let walletMetadata = try createHandler(requestByValue()).getWalletMetadata(walletConfig: walletConfig)

        XCTAssertEqual(["x509_san_dns"], walletMetadata["client_id_prefixes_supported"] as? [String])
        XCTAssertEqual(["ES256", "EdDSA"], walletMetadata["request_object_signing_alg_values_supported"] as? [String])
    }

    private func makeWalletConfig(
        clientIdPrefixesSupported: [ClientIdPrefix] = [.x509SanDns],
        requestObjectSigningAlgValuesSupported: [SignatureAlgorithm]? = [.es256, .edDsa],
        verifierTrustAnchors: [String] = [X509HashTestData.rootCertificateAuthority.x5cEntry],
        skipResponseUriHostMatch: Bool = false
    ) -> WalletConfig {
        return WalletConfig(
            clientIdPrefixesSupported: clientIdPrefixesSupported,
            requestObjectSigningAlgValuesSupported: requestObjectSigningAlgValuesSupported,
            verifierTrustAnchors: verifierTrustAnchors,
            skipResponseUriHostMatch: skipResponseUriHostMatch
        )
    }

    private func createHandler(
        _ parameters: [String: Any],
        setResponseDispatchInfo: ((ResponseDispatchInfo) -> Void)? = nil
    ) -> X509SanDnsPrefixAuthorizationRequestHandler {
        return X509SanDnsPrefixAuthorizationRequestHandler(
            clientId: parameters[AuthorizationRequestFieldConstants.clientId] as! String,
            specVersion: .v1,
            authorizationRequestParameters: parameters,
            walletConfig: walletConfig,
            setResponseDispatchInfo: setResponseDispatchInfo ?? mockSetResponseDispatchInfo,
            walletNonce: walletNonce,
            networkManager: mockNetworkManager
        )
    }

    private func requestByValue(_ request: String? = nil, clientId: String = verifierClientId) -> [String: Any] {
        return [
            AuthorizationRequestFieldConstants.clientId: clientId,
            AuthorizationRequestFieldConstants.request: request ?? signedRequestObject()
        ]
    }

    private func requestObjectPayload(
        clientId: String = verifierClientId,
        walletNonce: String? = nil,
        responseUri: String = verifierResponseUri
    ) -> [String: Any] {
        return X509HashTestData.requestObjectPayload(clientId: clientId, walletNonce: walletNonce, responseUri: responseUri)
    }

    private func draft23RequestObjectPayload(responseUri: String = verifierResponseUri) -> [String: Any] {
        var payload = requestObjectPayload(responseUri: responseUri)
        payload.removeValue(forKey: AuthorizationRequestFieldConstants.dcqlQuery)
        payload[AuthorizationRequestFieldConstants.presentationDefinition] = presentationDefinition
        return payload
    }

    private func signedRequestObject(
        credential: X509VerifierCredential? = nil,
        clientId: String = verifierClientId,
        alg: String = "ES256",
        header: [String: Any]? = nil,
        payload: [String: Any]? = nil,
        signingKey: VerifierSigningKey? = nil
    ) -> String {
        let credential = credential ?? verifier
        return X509HashTestData.signRequestObject(
            header: header ?? X509HashTestData.requestObjectHeader(credential, alg: alg),
            payload: payload ?? requestObjectPayload(clientId: clientId),
            signingKey: signingKey ?? credential.signingKey
        )
    }

    private func assertRequestObjectRejected(
        _ request: String,
        expectedMessage: String,
        file: StaticString = #file,
        line: UInt = #line
    ) async {
        await XCTAssertAsyncThrowsError(try await createHandler(requestByValue(request)).handle()) { error in
            assertOpenID4VPException(error,
                                     expectedMessage: "Request URI response validation failed - \(expectedMessage)",
                                     expectedCode: OpenID4VPErrorCodes.invalidRequestObject,
                                     file: file,
                                     line: line)
        }
    }

    private func assertRequestObjectRejectedAsUntrusted(_ request: String, file: StaticString = #file, line: UInt = #line) async {
        await XCTAssertAsyncThrowsError(try await createHandler(requestByValue(request)).handle()) { error in
            let exception = error as? OpenID4VPException
            XCTAssertEqual(OpenID4VPErrorCodes.invalidRequestObject, exception?.errorCode, file: file, line: line)
            XCTAssertTrue(
                exception?.message.hasPrefix("Request URI response validation failed - x5c certificate chain is not trusted: ") == true,
                "\(error)",
                file: file,
                line: line
            )
            XCTAssertEqual(exception?.notifyVerifier, true, file: file, line: line)
        }
    }

    private func createSelfSignedSanDnsVerifierCredential() throws -> X509VerifierCredential {
        let privateKey = P256.Signing.PrivateKey()
        let subject = try DistinguishedName { CommonName(verifierDnsName) }
        let selfSignedCertificate = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: .init(privateKey.publicKey),
            notValidBefore: Date() - X509HashTestData.dayInSeconds,
            notValidAfter: Date() + 365 * X509HashTestData.dayInSeconds,
            issuer: subject,
            subject: subject,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(KeyUsage(digitalSignature: true))
                SubjectAlternativeNames([GeneralName.dnsName(verifierDnsName)])
            },
            issuerPrivateKey: .init(privateKey)
        )
        return X509VerifierCredential(certificate: selfSignedCertificate, signingKey: .p256(privateKey), intermediateCertificates: [])
    }
}

private final class ResponseDispatchInfoRecorder {
    private(set) var dispatchInfos: [ResponseDispatchInfo] = []

    func record(_ dispatchInfo: ResponseDispatchInfo) {
        dispatchInfos.append(dispatchInfo)
    }
}

private func createSanDnsVerifierCredential(
    dnsNames: [String] = [verifierDnsName],
    keyType: VerifierKeyType = .p256,
    organization: String = "Demo Bank",
    commonName: String = "Demo Verifier",
    notValidBefore: Date = Date() - X509HashTestData.dayInSeconds,
    notValidAfter: Date = Date() + 365 * X509HashTestData.dayInSeconds,
    issuer: TestCertificateAuthority = X509HashTestData.rootCertificateAuthority,
    keyUsage: KeyUsage? = KeyUsage(digitalSignature: true)
) -> X509VerifierCredential {
    return X509HashTestData.createVerifierCredential(
        keyType: keyType,
        organization: organization,
        commonName: commonName,
        notValidBefore: notValidBefore,
        notValidAfter: notValidAfter,
        issuer: issuer,
        keyUsage: keyUsage,
        subjectAlternativeNames: SubjectAlternativeNames(dnsNames.map { GeneralName.dnsName($0) })
    )
}
