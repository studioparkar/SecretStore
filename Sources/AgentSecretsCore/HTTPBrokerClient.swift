import Foundation

public struct BrokerAuthentication: Sendable, Equatable {
    public var authType: AuthType
    public var secret: String
    public var customHeaderName: String?

    public init(authType: AuthType, secret: String, customHeaderName: String? = nil) {
        self.authType = authType
        self.secret = secret
        self.customHeaderName = customHeaderName
    }

    public var headerName: String {
        switch authType {
        case .bearer: "Authorization"
        case .customHeader: customHeaderName ?? ""
        }
    }

    public var headerValue: String {
        switch authType {
        case .bearer: "Bearer \(secret)"
        case .customHeader: secret
        }
    }
}

public struct BrokerHTTPResult: Sendable, Equatable {
    public var status: Int
    public var headers: [String: String]
    public var bodyText: String
    public var bodyBytes: Int
    public var finalHost: String
    public var redirectCount: Int

    public init(
        status: Int, headers: [String: String], bodyText: String, bodyBytes: Int, finalHost: String,
        redirectCount: Int
    ) {
        self.status = status
        self.headers = headers
        self.bodyText = bodyText
        self.bodyBytes = bodyBytes
        self.finalHost = finalHost
        self.redirectCount = redirectCount
    }
}

public final class HTTPBrokerClient: @unchecked Sendable {
    private let protocolClasses: [AnyClass]?

    public init(protocolClasses: [AnyClass]? = nil) {
        self.protocolClasses = protocolClasses
    }

    public func execute(
        profile: SecretProfile, method: HTTPMethod, path: String, headers: [String: String],
        body: Data?, authentication: BrokerAuthentication
    ) async throws -> BrokerHTTPResult {
        guard (body?.count ?? 0) <= AgentSecretsConstants.requestBodyLimit else {
            throw AgentSecretsErrorCode.requestTooLarge
        }
        try HTTPValidation.validateAgentHeaders(
            headers,
            customAuthHeader: authentication.authType == .customHeader
                ? authentication.customHeaderName : nil)
        let url = try HTTPValidation.resolvedURL(baseURL: profile.baseURL, path: path)
        guard let host = url.host?.lowercased(), host == profile.baseHost.lowercased() else {
            throw AgentSecretsErrorCode.invalidURL
        }
        guard !authentication.headerName.isEmpty,
            HTTPValidation.validateHeaderName(authentication.headerName)
        else {
            throw AgentSecretsErrorCode.invalidRequest
        }

        var request = URLRequest(
            url: url, timeoutInterval: AgentSecretsConstants.httpTimeoutSeconds)
        request.httpMethod = method.rawValue
        request.httpBody = body
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.setValue(authentication.headerValue, forHTTPHeaderField: authentication.headerName)

        let redirectDelegate = RedirectDelegate(
            allowedHost: host, authHeaderName: authentication.headerName,
            authHeaderValue: authentication.headerValue)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = AgentSecretsConstants.httpTimeoutSeconds
        configuration.timeoutIntervalForResource = AgentSecretsConstants.httpTimeoutSeconds
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        if let protocolClasses {
            configuration.protocolClasses = protocolClasses
        }
        let session = URLSession(
            configuration: configuration, delegate: redirectDelegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        do {
            try Task.checkCancellation()
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw AgentSecretsErrorCode.networkError
            }
            guard !(await redirectDelegate.rejected) else {
                throw AgentSecretsErrorCode.networkError
            }
            guard data.count <= AgentSecretsConstants.responseBodyLimit else {
                throw AgentSecretsErrorCode.responseTooLarge
            }
            let responseHeaders = normalizedHeaders(from: http)
            guard HTTPValidation.responseIsTextual(headers: responseHeaders, data: data),
                let text = String(data: data, encoding: .utf8)
            else {
                throw AgentSecretsErrorCode.unsupportedResponseType
            }
            return BrokerHTTPResult(
                status: http.statusCode,
                headers: responseHeaders,
                bodyText: text,
                bodyBytes: data.count,
                finalHost: http.url?.host?.lowercased() ?? host,
                redirectCount: await redirectDelegate.redirectCount
            )
        } catch let code as AgentSecretsErrorCode {
            throw code
        } catch {
            throw AgentSecretsErrorCode.networkError
        }
    }

    // Credential probe — used only for UI test feedback.
    // It still uses the broker's same-host redirect guard so a test request
    // never forwards a credential-bearing header to an unexpected host.
    public func probe(
        baseURL: String, path: String, authType: AuthType, secret: String, customHeaderName: String?
    ) async -> (statusCode: Int?, message: String) {
        guard let url = try? HTTPValidation.resolvedURL(baseURL: baseURL, path: path),
            let host = url.host?.lowercased()
        else {
            return (nil, "Invalid URL.")
        }
        let auth = BrokerAuthentication(
            authType: authType, secret: secret, customHeaderName: customHeaderName)
        guard !auth.headerName.isEmpty, HTTPValidation.validateHeaderName(auth.headerName) else {
            return (nil, "Invalid auth configuration.")
        }
        if authType == .customHeader
            && HTTPValidation.isForbiddenHeader(auth.headerName, customAuthHeader: nil)
        {
            return (nil, "Invalid auth configuration.")
        }
        var request = URLRequest(
            url: url, timeoutInterval: AgentSecretsConstants.httpTimeoutSeconds)
        request.httpMethod = "GET"
        request.setValue(auth.headerValue, forHTTPHeaderField: auth.headerName)
        let redirectDelegate = RedirectDelegate(
            allowedHost: host, authHeaderName: auth.headerName, authHeaderValue: auth.headerValue)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = AgentSecretsConstants.httpTimeoutSeconds
        configuration.timeoutIntervalForResource = AgentSecretsConstants.httpTimeoutSeconds
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        if let protocolClasses { configuration.protocolClasses = protocolClasses }
        let session = URLSession(
            configuration: configuration, delegate: redirectDelegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            let (_, response) = try await session.data(for: request)
            guard !(await redirectDelegate.rejected) else { return (nil, "Redirect rejected.") }
            guard let http = response as? HTTPURLResponse else { return (nil, "No HTTP response.") }
            let ok = (200..<300).contains(http.statusCode)
            return (
                http.statusCode, "HTTP \(http.statusCode)\(ok ? " — credentials accepted" : "")"
            )
        } catch {
            return (nil, "Request failed.")
        }
    }

    private func normalizedHeaders(from response: HTTPURLResponse) -> [String: String] {
        var headers: [String: String] = [:]
        for (key, value) in response.allHeaderFields {
            guard let name = key as? String else { continue }
            headers[name.lowercased()] = String(describing: value)
        }
        return headers
    }
}

private actor RedirectState {
    private(set) var count = 0
    private(set) var rejected = false

    func next() throws -> Int {
        count += 1
        if count > 3 { throw AgentSecretsErrorCode.networkError }
        return count
    }

    func reject() {
        rejected = true
    }
}

private final class RedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let allowedHost: String
    private let authHeaderName: String
    private let authHeaderValue: String
    private let state = RedirectState()

    init(allowedHost: String, authHeaderName: String, authHeaderValue: String) {
        self.allowedHost = allowedHost
        self.authHeaderName = authHeaderName
        self.authHeaderValue = authHeaderValue
    }

    var redirectCount: Int {
        get async { await state.count }
    }

    var rejected: Bool {
        get async { await state.rejected }
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest
    ) async -> URLRequest? {
        guard (try? await state.next()) != nil else {
            await state.reject()
            return nil
        }
        guard let url = request.url, url.scheme?.lowercased() == "https",
            url.host?.lowercased() == allowedHost
        else {
            await state.reject()
            return nil
        }
        var accepted = request
        accepted.setValue(authHeaderValue, forHTTPHeaderField: authHeaderName)
        return accepted
    }
}
