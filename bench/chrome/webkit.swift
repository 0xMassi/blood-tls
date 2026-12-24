import AppKit
import WebKit

final class Visit: NSObject, WKNavigationDelegate {
    var left = CommandLine.arguments.dropFirst().filter { $0.hasPrefix("https") }.map { URLRequest(url: URL(string: $0)!) }
    let quiet = UserDefaults.standard.double(forKey: "-wait") / 1000

    func webView(_: WKWebView, respondTo challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?)
    {
        guard ["localhost", "127.0.0.1"].contains(challenge.protectionSpace.host),
            let trust = challenge.protectionSpace.serverTrust else {
            return (.performDefaultHandling, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }

    func webView(_ view: WKWebView, didFinish _: WKNavigation!) {
        guard !left.isEmpty else { return DispatchQueue.main.asyncAfter(deadline: .now() + 1) { exit(0) } }
        DispatchQueue.main.asyncAfter(deadline: .now() + quiet) { view.load(self.left.removeFirst()) }
    }
    func webView(_: WKWebView, didFail _: WKNavigation!, withError _: Error) { exit(1) }
    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError _: Error) { exit(1) }
}

UserDefaults.standard.setVolatileDomain(
    ["AppleLanguages": ["en-US"], "WebKitExperimentalCFNetworkNetworkLoaderEnabled": true], forName: UserDefaults.argumentDomain)
let version = Bundle(path: "/Applications/Safari.app")!.infoDictionary!["CFBundleShortVersionString"]!
let settings = WKWebViewConfiguration()
settings.websiteDataStore = .nonPersistent()
settings.applicationNameForUserAgent = "Version/\(version) Safari/605.1.15"
let visit = Visit()
let view = WKWebView(frame: .init(x: 0, y: 0, width: 800, height: 600), configuration: settings)
view.navigationDelegate = visit
view.load(visit.left.removeFirst())
NSApplication.shared.setActivationPolicy(.prohibited)
NSApplication.shared.run()
