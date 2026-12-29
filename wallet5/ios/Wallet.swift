import SwiftUI
import WebKit
import CryptoKit
import LocalAuthentication
import Security

@main
struct WalletApp: App {
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            WalletView().overlay {
                if phase != .active { Color.black.ignoresSafeArea() }
            }
        }
    }
}

struct WalletView: UIViewRepresentable {
    func makeCoordinator() -> Bridge { Bridge() }
    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.userContentController.add(context.coordinator, name: "msl")
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        context.coordinator.view = view
        let index = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "web")!
        context.coordinator.index = index
        view.loadFileURL(index, allowingReadAccessTo: index.deletingLastPathComponent())
        return view
    }
    func updateUIView(_ view: WKWebView, context: Context) {}
}

final class Bridge: NSObject, WKScriptMessageHandler, WKNavigationDelegate {
    weak var view: WKWebView?
    var index: URL?
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.request.url == index && action.targetFrame?.isMainFrame == true ? .allow : .cancel)
    }
    func respond(_ ok: Bool, _ text: String) {
        DispatchQueue.main.async { [weak self] in
            guard let self, let v = self.view, v.url == self.index else { return }
            v.callAsyncJavaScript("window.deviceResult(ok, value)", arguments: ["ok":ok,"value":text], in: nil, in: .page, completionHandler: nil)
        }
    }
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, view?.url == index,
            let str = message.body as? String, let data = str.data(using:.utf8),
            let obj = try? JSONDecoder().decode([String:String].self, from:data),
            let id = obj["key"], id.range(of:"^[a-f0-9]{32}$",options:.regularExpression) != nil,
            let op = obj["op"], let msg = obj["msg"] else { return }
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            do {
                if op == "wasm", let asset = Bundle.main.url(forResource:"proof",withExtension:"wasm",subdirectory:"web") {
                    self?.respond(true,try Data(contentsOf:asset).base64EncodedString())
                    return
                }
                guard SecureEnclave.isAvailable else { throw BridgeError.unavailable }
                let label = "msl5-" + id
                let ctx = LAContext()
                ctx.localizedReason = "Approve this MSL test transfer"
                if op == "new" {
                    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,error:nil),
                        let access = SecAccessControlCreateWithFlags(nil,kSecAttrAccessibleWhenUnlockedThisDeviceOnly,[.privateKeyUsage,.biometryCurrentSet],nil)
                    else { throw BridgeError.unavailable }
                    let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl:access,authenticationContext:ctx)
                    let attributes: [String:Any] = [kSecClass as String:kSecClassGenericPassword,kSecAttrAccount as String:label,kSecAttrAccessible as String:kSecAttrAccessibleWhenUnlockedThisDeviceOnly,kSecValueData as String:k.dataRepresentation]
                    guard SecItemAdd(attributes as CFDictionary,nil) == errSecSuccess else { throw BridgeError.unavailable }
                    self?.respond(true,k.publicKey.x963Representation.base64EncodedString())
                } else {
                    guard op == "sign", msg.utf8.count <= 768, let f = try JSONSerialization.jsonObject(with:Data(msg.utf8)) as? [Any] else { throw BridgeError.unavailable }
                    if f.count == 11 {
                        guard f[0] as? String == "MSL39", f[1] as? Int == 91938236,
                              let dest = f[4] as? String, dest.hasPrefix("p5"), dest.count == 45,
                              let amount = f[5] as? String, let fee = f[7] as? String, f[10] as? String == fee,
                              let start = f[8] as? Int, let end = f[9] as? Int, start > 0, end >= start, end - start < 100 else { throw BridgeError.unavailable }
                        ctx.localizedReason = "Send \(amount) base units to \(dest), fee \(fee) units through block \(end)"
                    } else if f.count == 16 {
                        guard f[0] as? String == "MSL22", let action = f[2] as? String,
                              ["pay","notice","register","request","invoice","schedule","cancel","accept","hold","release","india-uae","freeze","unfreeze","enroll","recover","abort","rotate"].contains(action),
                              let dest = f[4] as? String, dest.hasPrefix("p5"), dest.count == 45,
                              let amount = f[5] as? String, let fee = f[6] as? String else { throw BridgeError.unavailable }
                        let detail = action == "enroll" ? " Guardian \(f[10]) Backup \(f[11])" : (action == "schedule" ? " Count \(f[15]) every \(f[14])s" : "")
                        ctx.localizedReason = "\(action) \(amount) base units to \(dest), fee \(fee) units\(detail)"
                    } else {
                        guard f.count == 6 || f.count == 8, let recipient = f[f.count == 6 ? 2 : 3] as? String, let amount = f[f.count == 6 ? 3 : 4] as? String, recipient.hasPrefix("p5") else { throw BridgeError.unavailable }
                        let action = f.count == 6 ? "Send" : (f.first as? String ?? "")
                        guard ["Send","MSL6/enroll","MSL6/release","MSL6/approve"].contains(action) else { throw BridgeError.unavailable }
                        ctx.localizedReason = action + " " + amount + " base units to " + recipient + (action == "MSL6/enroll" ? " with " + (f[7] as? String ?? "") : "")
                    }
                    let q: [String:Any] = [kSecClass as String:kSecClassGenericPassword,kSecAttrAccount as String:label,kSecReturnData as String:true]
                    var result: CFTypeRef?
                    guard SecItemCopyMatching(q as CFDictionary,&result) == errSecSuccess, let blob = result as? Data else { throw BridgeError.unavailable }
                    let k = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation:blob,authenticationContext:ctx)
                    let signature = try k.signature(for:Data(msg.utf8))
                    self?.respond(true,signature.rawRepresentation.base64EncodedString())
                }
            } catch { self?.respond(false,"Device key or biometrics unavailable.") }
        }
    }
    enum BridgeError: Error { case unavailable }
}
