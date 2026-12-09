import SwiftUI
import AuthenticationServices
import CryptoKit

@MainActor
private final class BrowserSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    var session: ASWebAuthenticationSession?
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if os(macOS)
        return NSApplication.shared.keyWindow ?? ASPresentationAnchor()
        #else
        return UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
        #endif
    }

    func authorize(_ url: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let sheet = ASWebAuthenticationSession(url: url, callbackURLScheme: "com.kachd.app.auth") { callback, error in
                if let callback { continuation.resume(returning: callback) }
                else { continuation.resume(throwing: error ?? ClientFailure("Sign-in cancelled.")) }
            }
            session = sheet
            sheet.presentationContextProvider = self
            sheet.prefersEphemeralWebBrowserSession = true
            if !sheet.start() { continuation.resume(throwing: ClientFailure("Couldn’t open sign-in.")) }
        }
    }
}

struct SignInView: View {
    @EnvironmentObject private var engine: KachdEngine
    @State private var server = ""
    @State private var instance: InstanceDescriptor?
    @State private var username = ""
    @State private var email = ""
    @State private var displayName = ""
    @State private var password = ""
    @State private var invite = ""
    @State private var registration = false
    @State private var sending = false
    @State private var probing = false
    @State private var failure: String?
    @State private var choosing = false
    @State private var probe: String?
    @State private var probeNonce = 0
    @State private var browser = BrowserSignIn()
    @State private var switchingServer = false
    @FocusState private var focused: Field?

    private enum Field: Hashable { case username, email, displayName, password, invite }

    var body: some View {
        GeometryReader { geo in
            ScrollView {
                VStack(spacing: 0) {
                    Spacer(minLength: 24)
                    VStack(alignment: .leading, spacing: 16) {
                        HStack(spacing: 12) {
                            KachdMark(size: 44)
                            Text("Kachd").font(KachdTheme.display(24, relativeTo: .title2)).tracking(-0.5)
                        }
                        if choosing {
                            serverFields(inverse: true)
                        } else {
                            serverPill
                            if probing {
                                SkeletonRow(avatar: false)
                                SkeletonRow(avatar: false)
                            } else if let instance {
                                authFields(instance)
                            }
                        }
                        if let failure { InlineError(message: failure) { self.failure = nil } }
                        Hairline()
                        Label {
                            Text("OpenMLS E2EE private DMs · Self-hostable Rust servers.")
                        } icon: {
                            Image(systemName: "lock.fill").foregroundStyle(KachdTheme.statusEncrypted)
                        }
                            .font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                    }
                    .disabled(sending)
                    .card(padding: 28)
                    .frame(maxWidth: 400)
                    .padding(.horizontal, 20)
                    Spacer(minLength: 24)
                }
                .frame(maxWidth: .infinity, minHeight: geo.size.height)
            }
        }
        .background {
            RadialGradient(colors: [KachdTheme.canvas, KachdTheme.canvasDeep], center: .center,
                           startRadius: 0, endRadius: 520).ignoresSafeArea()
        }
        .sheet(isPresented: $switchingServer) {
            SheetPage(title: "Switch server") { serverFields(inverse: false) }
        }
        .onAppear {
            server = engine.origin
            if !engine.choosingServer && !server.isEmpty { connect(server) }
            else { choosing = true }
        }
        .task(id: "\(probe ?? "")|\(probeNonce)") {
            guard let probe else { probing = false; return }
            probing = true
            do {
                let info = try await engine.discover(probe)
                try Task.checkCancellation()
                instance = info
                probing = false
            } catch {
                if !Task.isCancelled {
                    failure = error.localizedDescription
                    probing = false
                    choosing = true
                }
            }
        }
    }

    private var serverPill: some View {
        let host = URL(string: instance?.canonicalOrigin ?? probe ?? server)?.host ?? server
        return HStack(spacing: 8) {
            if instance != nil { LiveDot() }
            else { Circle().fill(KachdTheme.inkMuted).frame(width: 7, height: 7) }
            Text(host).font(KachdTheme.mono).lineLimit(1).textSelection(.enabled)
            Spacer(minLength: 0)
            Button("Switch") { switchingServer = true }
                .buttonStyle(KachdButtonStyle(.ghost))
        }
        .padding(.leading, 10)
        .background(KachdTheme.surface3, in: .rect(cornerRadius: 8, style: .continuous))
    }

    private func serverFields(inverse: Bool) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Server origin").font(KachdTheme.caption)
            TextField("Server URL", text: $server)
                #if os(iOS)
                .keyboardType(.URL).textContentType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                #endif
                .submitLabel(.go)
                .font(KachdTheme.mono)
                .field()
                .onSubmit { if !server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { selectServer(server) } }
            #if DEBUG
            Button {
                selectServer(KachdEngine.localOrigin)
            } label: {
                Text("Local server").font(KachdTheme.monoSmall)
            }.buttonStyle(KachdButtonStyle(.ghost))
            #endif
            ForEach(engine.recentOrigins.filter { $0 != KachdEngine.localOrigin }, id: \.self) { origin in
                Button { selectServer(origin) } label: {
                    Text(URL(string: origin)?.host ?? origin).font(KachdTheme.monoSmall)
                }.buttonStyle(KachdButtonStyle(.ghost))
            }
            Button { selectServer(server) } label: {
                Text("Connect").frame(maxWidth: .infinity)
            }
            .buttonStyle(KachdButtonStyle(inverse ? .inverse : .primary, height: authButtonHeight))
            .disabled(server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    @ViewBuilder private func authFields(_ instance: InstanceDescriptor) -> some View {
        if instance.localAuthEnabled {
            let inviteRequired = ["invite", "invite_only"].contains(instance.registrationMode)
            let usernameLabel = registration ? "Username" : "Username or email"
            if !["closed", "disabled"].contains(instance.registrationMode) {
                KachdSegmentedControl(label: "Account", options: [(false, "Sign In"), (true, "Create Account")], selection: $registration)
            }
            authField(usernameLabel, field: .username) {
                TextField(usernameLabel, text: $username, prompt: Text(usernameLabel).foregroundStyle(KachdTheme.inkMuted))
                    .textContentType(.username)
                    .submitLabel(.next).onSubmit { focused = registration ? .email : .password }
                    #if os(iOS)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    #endif
            }
            if registration {
                authField("Email", field: .email) {
                    TextField("Email", text: $email, prompt: Text("Email").foregroundStyle(KachdTheme.inkMuted))
                        .textContentType(.emailAddress)
                        .submitLabel(.next).onSubmit { focused = .displayName }
                        #if os(iOS)
                        .keyboardType(.emailAddress).textInputAutocapitalization(.never).autocorrectionDisabled()
                        #endif
                }
                authField("Display name", field: .displayName) {
                    TextField("Display name", text: $displayName, prompt: Text("Optional").foregroundStyle(KachdTheme.inkMuted))
                        .submitLabel(.next).onSubmit { focused = inviteRequired ? .invite : .password }
                }
                if inviteRequired {
                    authField("Invite code", field: .invite) {
                        TextField("Invite code", text: $invite).font(KachdTheme.mono)
                            #if os(iOS)
                            .textContentType(.oneTimeCode).textInputAutocapitalization(.never).autocorrectionDisabled()
                            #endif
                            .submitLabel(.next).onSubmit { focused = .password }
                    }
                }
            }
            let valid = !username.isEmpty && !password.isEmpty &&
                (!registration || (!email.isEmpty && (!inviteRequired || !invite.isEmpty)))
            authField("Password", field: .password) {
                SecureField("Password", text: $password, prompt: Text("Password").foregroundStyle(KachdTheme.inkMuted))
                    .textContentType(registration ? .newPassword : .password)
                    .submitLabel(.go).onSubmit { if valid { submit(instance, oidc: false) } }
            }
            Button { submit(instance, oidc: false) } label: {
                Text(sending ? "Working…" : registration ? "Create Account" : "Sign In")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(KachdButtonStyle(.inverse, height: authButtonHeight))
            .disabled(!valid)
            .keyboardShortcut(.defaultAction)
        }
        if instance.oidcEnabled {
            Button { submit(instance, oidc: true) } label: {
                Text("Continue with single sign-on").frame(maxWidth: .infinity)
            }
            .buttonStyle(KachdButtonStyle(instance.localAuthEnabled ? .secondary : .inverse, height: authButtonHeight))
        }
        if !instance.localAuthEnabled && !instance.oidcEnabled {
            InlineError(message: "This server has no native sign-in method enabled.")
        }
    }

    private var authButtonHeight: CGFloat { max(40, KachdTheme.iconTarget) }

    private func authField<Content: View>(_ label: String, field: Field, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(KachdTheme.caption.weight(.medium)).accessibilityHidden(true)
            content()
                .focused($focused, equals: field)
                .modifier(KachdTextFieldStyle(focused: focused == field))
        }
    }

    private func selectServer(_ origin: String) {
        switchingServer = false
        connect(origin)
    }

    private func connect(_ input: String) {
        server = input
        choosing = false
        instance = nil
        failure = nil
        registration = false
        password = ""
        invite = ""
        displayName = ""
        probe = input
        probeNonce += 1
    }

    private func submit(_ info: InstanceDescriptor, oidc: Bool) {
        sending = true; failure = nil
        Task {
            defer { sending = false }
            do {
                let base = try KachdEngine.canonical(info.canonicalOrigin)
                if oidc { try await singleSignOn(base) }
                else {
                    let device = KachdEngine.deviceName
                    let command: Command = registration
                        ? .register(request: RegisterRequest(email: email, username: username, displayName: displayName.isEmpty ? nil : displayName, password: password, inviteCode: invite.isEmpty ? nil : invite, deviceName: device, platform: KachdEngine.platform))
                        : .login(request: LoginRequest(identifier: username, password: password, deviceName: device, platform: KachdEngine.platform))
                    try await engine.login(command, at: base)
                }
                password = ""
            } catch { failure = error.localizedDescription }
        }
    }

    private func singleSignOn(_ base: String) async throws {
        func b64(_ bytes: Data) -> String {
            bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let verifier = b64(try KeychainStore.randomBytes())
        let start = NativeAuthStartRequest(callbackUri: "com.kachd.app.auth://callback",
            codeChallenge: b64(Data(SHA256.hash(data: Data(verifier.utf8)))), platform: KachdEngine.platform)
        let attempt: NativeAuthStartResponse = try await engine.rest("/api/v1/auth/native/start", method: "POST",
            body: JSONEncoder().encode(start), publicOrigin: base).decode()
        guard let url = URL(string: attempt.authorizeUrl),
              url.scheme == URL(string: base)?.scheme, url.user == nil, url.password == nil,
              url.host()?.lowercased() == URL(string: base)?.host()?.lowercased(),
              (url.port ?? (url.scheme == "https" ? 443 : 80)) == (URL(string: base)?.port ?? (url.scheme == "https" ? 443 : 80)) else { throw ClientFailure("Invalid authorization URL.") }
        let callback = try await browser.authorize(url)
        guard let parts = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              parts.scheme == "com.kachd.app.auth", parts.host == "callback", parts.path.isEmpty,
              parts.fragment == nil, parts.user == nil, parts.password == nil, parts.port == nil,
              let code = parts.queryItems?.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
            throw ClientFailure("Invalid sign-in callback.")
        }
        let claim = NativeAuthClaimRequest(attemptId: attempt.attemptId, code: code, codeVerifier: verifier)
        let result: AuthSessionResponse = try await engine.rest("/api/v1/auth/native/claim", method: "POST",
            body: JSONEncoder().encode(claim), publicOrigin: base).decode()
        try await engine.configure(base)
        try await engine.restore(result.token, base)
    }
}
