import AgentSecretsCore
import AppKit
import CryptoKit
import SwiftUI

#if !APP_STORE
    /// Resolves and caches per-endpoint favicons.
    ///
    /// The standalone app tries the endpoint's host, then its parent host over
    /// HTTPS. No third-party favicon service is contacted, redirects are refused,
    /// and every failure path returns `nil`
    /// so the UI falls back to the existing SF Symbol. Nothing is written to receipts
    /// or diagnostics; no secrets are involved.
    @MainActor
    final class EndpointIconStore: ObservableObject {
        private let cacheDirectory: URL?
        private var memoryCache: [String: NSImage] = [:]
        private var negativeCache: [String: Date] = [:]
        private var inFlight: [String: Task<NSImage?, Never>] = [:]

        private let maxBytes = 524_288  // 512 KB
        private let requestTimeout: TimeInterval = 8
        private let negativeTTL: TimeInterval = 600

        init() {
            cacheDirectory = try? AgentSecretsPaths.appSupportDirectory()
                .appendingPathComponent("IconCache", isDirectory: true)
        }

        /// Returns a cached or freshly fetched favicon for `host`, or `nil` when
        /// none can be obtained safely. Concurrent calls for the same host share a
        /// single in-flight load.
        func icon(for host: String?) async -> NSImage? {
            guard let key = normalized(host) else { return nil }
            if let cached = memoryCache[key] { return cached }
            if let failedAt = negativeCache[key], Date().timeIntervalSince(failedAt) < negativeTTL {
                return nil
            }
            if let existing = inFlight[key] { return await existing.value }

            let task = Task { await load(host: key) }
            inFlight[key] = task
            let result = await task.value
            inFlight[key] = nil
            return result
        }

        // MARK: - Loading

        private func load(host: String) async -> NSImage? {
            if let cached = await loadFromDisk(host: host) {
                memoryCache[host] = cached
                negativeCache[host] = nil
                return cached
            }

            for url in candidateURLs(for: host) {
                if let image = await fetch(url: url) {
                    memoryCache[host] = image
                    negativeCache[host] = nil
                    persist(image, host: host)
                    return image
                }
            }

            negativeCache[host] = Date()
            return nil
        }

        /// The endpoint's own host, then — only when the host has 3+ labels — its
        /// parent domain (leftmost label dropped). No other origins are produced.
        private func candidateURLs(for host: String) -> [URL] {
            var urls: [URL] = []
            if let own = URL(string: "https://\(host)/favicon.ico") {
                urls.append(own)
            }
            let labels = host.split(separator: ".")
            if labels.count >= 3 {
                let parent = labels.dropFirst().joined(separator: ".")
                if parent != host, let parentURL = URL(string: "https://\(parent)/favicon.ico") {
                    urls.append(parentURL)
                }
            }
            return urls
        }

        private func fetch(url: URL) async -> NSImage? {
            guard url.scheme == "https" else { return nil }

            var request = URLRequest(url: url)
            request.httpMethod = "GET"
            request.timeoutInterval = requestTimeout

            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForRequest = requestTimeout
            configuration.timeoutIntervalForResource = requestTimeout
            configuration.httpCookieStorage = nil
            configuration.urlCache = nil
            configuration.httpShouldSetCookies = false

            let session = URLSession(configuration: configuration)
            defer { session.finishTasksAndInvalidate() }

            guard
                let (data, response) = try? await session.data(
                    for: request, delegate: RedirectRefusingDelegate())
            else { return nil }

            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return nil
            }

            let contentType = (http.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
            guard contentType.contains("image") || contentType.contains("icon") else { return nil }

            guard (1...maxBytes).contains(data.count) else { return nil }

            guard let image = NSImage(data: data), image.size.width > 0, image.size.height > 0
            else { return nil }

            return image
        }

        // MARK: - Disk cache

        private func loadFromDisk(host: String) async -> NSImage? {
            guard let url = cacheFileURL(for: host) else { return nil }
            let data = await Task.detached(priority: .utility) { try? Data(contentsOf: url) }.value
            guard
                let data, !data.isEmpty,
                let image = NSImage(data: data), image.size.width > 0, image.size.height > 0
            else { return nil }
            return image
        }

        private func persist(_ image: NSImage, host: String) {
            guard let directory = cacheDirectory, let url = cacheFileURL(for: host) else { return }
            guard
                let tiff = image.tiffRepresentation,
                let bitmap = NSBitmapImageRep(data: tiff),
                let png = bitmap.representation(using: .png, properties: [:])
            else { return }
            Task.detached(priority: .utility) {
                try? FileManager.default.createDirectory(
                    at: directory, withIntermediateDirectories: true)
                try? png.write(to: url)
            }
        }

        private func cacheFileURL(for host: String) -> URL? {
            cacheDirectory?.appendingPathComponent("\(cacheFileName(for: host)).png")
        }

        private func cacheFileName(for host: String) -> String {
            let digest = SHA256.hash(data: Data(host.utf8))
            return digest.map { String(format: "%02x", $0) }.joined()
        }

        // MARK: - Helpers

        private func normalized(_ host: String?) -> String? {
            guard let host else { return nil }
            let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return trimmed.isEmpty ? nil : trimmed
        }
    }

    /// A stateless task delegate that refuses every HTTP redirect.
    private final class RedirectRefusingDelegate: NSObject, URLSessionTaskDelegate,
        @unchecked Sendable
    {
        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest
        ) async -> URLRequest? {
            nil
        }
    }
#endif

/// Displays an endpoint favicon when available, falling back to an SF Symbol tile.
struct EndpointIconView: View {
    let host: String?
    var size: CGFloat = 34
    var cornerRadius: CGFloat = Theme.Radius.md
    var symbolSize: CGFloat = 16
    var prominent: Bool = false
    var fallbackSystemImage: String = "key.fill"

    #if !APP_STORE
        @EnvironmentObject private var iconStore: EndpointIconStore
        @State private var image: NSImage?
    #endif

    var body: some View {
        Group {
            #if APP_STORE
                fallbackTile
            #else
                if let image {
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .fill(Theme.faviconPlate)
                        .overlay(
                            Image(nsImage: image)
                                .resizable()
                                .interpolation(.high)
                                .aspectRatio(contentMode: .fit)
                                .padding(size * 0.18)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                                .stroke(Theme.hairline, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                } else {
                    fallbackTile
                }
            #endif
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
        #if !APP_STORE
            .task(id: host) {
                image = nil
                let result = await iconStore.icon(for: host)
                if !Task.isCancelled { image = result }
            }
        #endif
    }

    @ViewBuilder
    private var fallbackTile: some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(Theme.insetSurface)
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
            .overlay(
                Image(systemName: fallbackSystemImage)
                    .font(.system(size: symbolSize, weight: .semibold))
                    .foregroundStyle(prominent ? .primary : .secondary)
            )
    }
}
