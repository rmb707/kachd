import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var engine: KachdEngine
    @State private var name = ""
    @State private var bio = ""
    @State private var status = "online"
    @State private var customStatus = ""
    @State private var changingPassword = false
    @State private var deletingAccount = false
    @State private var confirm = false
    @State private var changeServer = false
    @State private var enrolling = false
    @State private var syncing = false
    @State private var revoke: DeviceSessionInfo?
    var asSheet = false

    var body: some View {
        Group {
            if asSheet { SheetPage(title: "Settings") { panels } }
            else {
                Page(title: "Settings") { panels }
                    #if os(iOS)
                    .toolbar(.hidden, for: .tabBar)
                    #endif
            }
        }
        .confirmationDialog(changeServer ? "Switch Server?" : "Sign Out?", isPresented: $confirm, titleVisibility: .visible) {
            Button(changeServer ? "Sign Out and Choose Server" : "Sign Out", role: .destructive) {
                engine.perform { try await engine.signOut(chooseServer: changeServer) }
            }
        } message: {
            Text(engine.origin)
        }
        .sheet(isPresented: $changingPassword) { ChangePasswordView() }
        .sheet(isPresented: $deletingAccount) {
            if let username = engine.bootstrap?.user.username { DeleteAccountView(username: username) }
        }
        .sheet(isPresented: $enrolling) { MlsEnrollmentView() }
        .confirmationDialog("Revoke Session", isPresented: Binding(
            get: { revoke != nil }, set: { if !$0 { revoke = nil } }), titleVisibility: .visible, presenting: revoke) { device in
                Button("Revoke Session", role: .destructive) {
                    engine.perform {
                        try await engine.rest("/api/v1/account/devices/\(device.id)", method: "DELETE")
                        engine.revision += 1
                    }
                }
            }
    }

    @ViewBuilder private var panels: some View {
        if let user = engine.bootstrap?.user {
            SettingsPanel(title: "Account", icon: "person.crop.circle") {
                HStack(spacing: 12) {
                    PresenceAvatar(name: user.displayName, size: 44, online: user.status == "online", cutout: KachdTheme.surface2)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(user.displayName).font(KachdTheme.title).tracking(-0.25)
                        Text("@\(user.username)").font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary)
                    }
                }
                TextField("Display name", text: $name).field()
                TextField("Bio", text: $bio).field()
                Picker("Presence", selection: $status) {
                    Text("Online").tag("online")
                    Text("Idle").tag("idle")
                    Text("Do Not Disturb").tag("dnd")
                    Text("Invisible").tag("offline")
                }
                TextField("Custom status", text: $customStatus).field()
                Button("Save Profile") {
                    engine.perform {
                        let profile = UpdateProfileRequest(displayName: name, bio: bio, status: status, customStatus: customStatus)
                        try await engine.rest("/api/v1/account/profile", method: "PATCH", body: JSONEncoder().encode(profile))
                        engine.bootstrap = try await engine.call(.bootstrap).decode()
                    }
                }.buttonStyle(KachdButtonStyle(.primary)).disabled(name.isEmpty)
                Button("Change Password") { changingPassword = true }.buttonStyle(KachdButtonStyle(.secondary))
            }.onAppear {
                name = user.displayName
                bio = user.bio ?? ""
                status = ["online", "idle", "dnd", "offline"].contains(user.status) ? user.status : "online"
                customStatus = user.customStatus ?? ""
            }
        }
        SettingsPanel(title: "Privacy & security", icon: "lock.shield") {
            mlsStatus
        }
        SettingsPanel(title: "Active sessions", icon: "desktopcomputer") {
            Loaded(fetch: { try await engine.rest("/api/v1/account/devices").rows("devices") as [DeviceSessionInfo] }) { rows in
                if rows.isEmpty { Text("No active sessions").foregroundStyle(KachdTheme.inkSecondary) }
                ForEach(rows) { device in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(device.deviceName).font(KachdTheme.author)
                            Text(device.current ? "This device" : "\(device.platform) · \(formatRelative(device.lastSeenAt))")
                                .font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary)
                        }
                        Spacer(minLength: 0)
                        if !device.current {
                            Button("Revoke", role: .destructive) { revoke = device }
                                .buttonStyle(KachdButtonStyle(.danger))
                        }
                    }
                    Hairline()
                }
            }
        }
        SettingsPanel(title: "Notifications", icon: "bell") {
            PushPreferences()
            Hairline()
            Loaded(fetch: { try await engine.call(.getAccountSettings).decode(AccountSettings.self) }) { settings in
                NotificationPreferences(settings: settings)
            }
        }
        SettingsPanel(title: "Server", icon: "server.rack") {
            HStack {
                LiveDot(color: engine.realtimeConnected ? KachdTheme.statusOnline : KachdTheme.inkMuted, online: engine.realtimeConnected)
                Text(engine.realtimeConnected ? engine.origin : "Connecting…").font(KachdTheme.mono).textSelection(.enabled)
            }
            Button("Switch Server") { changeServer = true; confirm = true }.buttonStyle(KachdButtonStyle(.secondary))
        }
        SettingsPanel(title: "Sign out", icon: "rectangle.portrait.and.arrow.right") {
            Button("Sign Out", role: .destructive) { changeServer = false; confirm = true }
                .buttonStyle(KachdButtonStyle(.danger))
        }
        SettingsPanel(title: "Account deletion", icon: "person.crop.circle.badge.minus") {
            Button("Delete Account", role: .destructive) { deletingAccount = true }
                .buttonStyle(KachdButtonStyle(.danger))
        }
    }

    @ViewBuilder private var mlsStatus: some View {
        if engine.bootstrap?.capabilities.mlsDms == true {
            Loaded(fetch: { try await engine.call(.mlsStatus).decode(MlsStatusSummary.self) }) { status in
                Text(status.enrolled ? "Ready" : "Not set up").font(KachdTheme.author)
                if status.enrolled {
                    Text("\(status.keyPackagesRemaining) key packages remaining")
                        .font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary)
                    Button(syncing ? "Syncing…" : "Sync Inbox") {
                        syncing = true
                        engine.perform {
                            defer { syncing = false }
                            try await engine.syncPrivateInbox()
                            try await engine.platformCall("mls_refresh_status")
                            engine.revision += 1
                        }
                    }.buttonStyle(KachdButtonStyle(.secondary)).disabled(syncing)
                    Text("Trusted secure devices").font(KachdTheme.section)
                    Loaded(fetch: { try await engine.rest("/api/secure/v1/device-lists").rows("devices") as [TrustedSecureDevice] }) { devices in
                        let active = devices.filter { $0.status == "active" }
                        if active.isEmpty { Text("No trusted devices").foregroundStyle(KachdTheme.inkSecondary) }
                        ForEach(active) { device in
                            InfoRow(icon: "lock.shield", title: device.deviceName,
                                    detail: device.id == status.deviceId ? "This device" : device.platform)
                        }
                    }
                } else {
                    Button("Set Up This Device") { enrolling = true }.buttonStyle(KachdButtonStyle(.primary))
                }
            }
        } else {
            Text("Unavailable").font(KachdTheme.author)
        }
    }
}

private struct TrustedSecureDevice: Decodable, Identifiable {
    let deviceId: String
    let deviceName: String
    let platform: String
    let status: String
    var id: String { deviceId }
}

private struct DeleteAccountView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let username: String
    @State private var confirmation = ""
    @State private var deleting = false
    @State private var failure: String?

    var body: some View {
        SheetPage(title: "Delete Account") {
            Text("Permanently delete @\(username) from \(engine.origin). This removes your messages, files and devices and signs you out everywhere on this server.")
            Text("Communities where you are the only member will be deleted. In a shared community you own, the longest-serving active administrator becomes its owner.")
                .foregroundStyle(KachdTheme.inkSecondary)
            Text("Enter your username to confirm.")
            TextField("Username", text: $confirmation).field().autocorrectionDisabled()
            if let failure { InlineError(message: failure) { self.failure = nil } }
            Button("Permanently Delete Account", role: .destructive) {
                guard !deleting else { return }
                deleting = true
                failure = nil
                Task {
                    do { try await engine.deleteAccount(confirming: confirmation); dismiss() }
                    catch { failure = error.localizedDescription; deleting = false }
                }
            }
            .buttonStyle(KachdButtonStyle(.danger)).disabled(deleting || confirmation != username)
            Button("Cancel") { dismiss() }.buttonStyle(KachdButtonStyle(.secondary)).disabled(deleting)
        }
        .interactiveDismissDisabled(deleting)
    }
}

private struct ChangePasswordView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    @FocusState private var field: Field?
    @State private var current = ""
    @State private var replacement = ""
    @State private var repeated = ""
    @State private var saving = false

    private enum Field: Hashable { case current, replacement, repeated }
    private var valid: Bool { !current.isEmpty && !replacement.isEmpty && replacement == repeated }

    var body: some View {
        SheetPage(title: "Change Password") {
            SecureField("Current password", text: $current).textContentType(.password).field()
                .focused($field, equals: .current).submitLabel(.next).onSubmit { field = .replacement }
            SecureField("New password", text: $replacement).textContentType(.newPassword).field()
                .focused($field, equals: .replacement).submitLabel(.next).onSubmit { field = .repeated }
            SecureField("Confirm new password", text: $repeated).textContentType(.newPassword).field()
                .focused($field, equals: .repeated).submitLabel(.go).onSubmit(change)
            Button("Change Password", action: change).buttonStyle(KachdButtonStyle(.primary))
                .disabled(!valid || saving)
        }
    }

    private func change() {
        guard valid, !saving else { return }
        saving = true
        let request = ["currentPassword": current, "newPassword": replacement]
        engine.perform {
            defer { saving = false }
            try await engine.rest("/api/v1/account/password", method: "POST", body: JSONEncoder().encode(request))
            engine.revision += 1
            dismiss()
        }
    }
}

private struct SettingsPanel<Content: View>: View {
    let title: String
    let icon: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(title, systemImage: icon).font(KachdTheme.section).accessibilityAddTraits(.isHeader)
            Hairline()
            content
        }.card()
    }
}

private struct NotificationPreferences: View {
    @EnvironmentObject private var engine: KachdEngine
    @State private var value: AccountSettings
    @State private var persisted: AccountSettings
    @State private var saving = false
    @State private var rollback: AccountSettings?

    init(settings: AccountSettings) {
        _value = State(initialValue: settings)
        _persisted = State(initialValue: settings)
    }

    var body: some View {
        VStack(alignment: .leading) {
            Toggle("Direct messages", isOn: $value.notifyDms)
            Toggle("Mentions", isOn: $value.notifyMentions)
            Toggle("Replies", isOn: $value.notifyReplies)
            Toggle("Invites", isOn: $value.notifyInvites)
            Toggle("Friend requests", isOn: $value.notifyFriendRequests)
            Toggle("Calls", isOn: $value.notifyCalls)
            Toggle("Quiet hours", isOn: $value.quietHoursEnabled)
            if value.quietHoursEnabled {
                DatePicker("Start", selection: time(\.quietHoursStart, fallback: 22), displayedComponents: .hourAndMinute)
                DatePicker("End", selection: time(\.quietHoursEnd, fallback: 8), displayedComponents: .hourAndMinute)
            }
        }
        .toggleStyle(.switch)
        .onChange(of: value) { previous, next in
            if next == rollback {
                rollback = nil
                return
            }
            if !previous.quietHoursEnabled && next.quietHoursEnabled {
                value.quietHoursStart = next.quietHoursStart ?? "22:00"
                value.quietHoursEnd = next.quietHoursEnd ?? "08:00"
            }
            save()
        }
    }

    private func time(_ field: WritableKeyPath<AccountSettings, String?>, fallback: Int) -> Binding<Date> {
        Binding {
            let pieces = value[keyPath: field]?.split(separator: ":").compactMap { Int($0) } ?? []
            let hour = pieces.first ?? fallback
            let minute = pieces.dropFirst().first ?? 0
            return Calendar.current.date(bySettingHour: hour, minute: minute, second: 0, of: .now) ?? .now
        } set: { date in
            let parts = Calendar.current.dateComponents([.hour, .minute], from: date)
            value[keyPath: field] = String(format: "%02d:%02d", parts.hour ?? 0, parts.minute ?? 0)
        }
    }

    private func save() {
        guard !saving, value != persisted else { return }
        saving = true
        engine.perform {
            defer { saving = false }
            while value != persisted {
                let next = value
                do {
                    let decoder = JSONDecoder()
                    let encoder = JSONEncoder()
                    let before = try decoder.decode([String: JSONValue].self, from: encoder.encode(persisted))
                    let after = try decoder.decode([String: JSONValue].self, from: encoder.encode(next))
                    let changes = after.filter { key, value in key != "customStatus" && value != before[key] }
                    if !changes.isEmpty {
                        try await engine.rest("/api/v1/account/settings", method: "PATCH", body: encoder.encode(changes))
                    }
                    persisted = next
                } catch {
                    if value == next {
                        rollback = persisted
                        value = persisted
                        throw error
                    }
                    engine.error = error.localizedDescription
                }
            }
        }
    }
}

struct MlsEnrollmentView: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var completed = false

    var body: some View {
        SheetPage(title: "Set up private messaging") {
            Text(completed ? "Ready" : "Not set up").font(KachdTheme.section)
            if completed {
                Button("Done") { dismiss() }.buttonStyle(KachdButtonStyle(.primary))
            } else {
                Button(busy ? "Setting Up…" : "Set Up This Device", action: enroll)
                    .buttonStyle(KachdButtonStyle(.primary)).disabled(busy)
            }
        }
        .kachdFeedback(.success, trigger: completed)
    }

    private func enroll() {
        busy = true
        engine.perform {
            defer { busy = false }
            let result = try await engine.call(.mlsEnrollDevice(deviceName: KachdEngine.deviceName, platform: KachdEngine.platform))
            guard (try? result["stage"]?.decode(String.self)) == "enrolled" else {
                throw ClientFailure("Private messaging setup could not be completed.")
            }
            completed = true
            engine.revision += 1
        }
    }
}
