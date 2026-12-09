import SwiftUI
import UniformTypeIdentifiers

enum VaultFilter: String, CaseIterable, Identifiable {
    case files = "Files"
    case mine = "My Files"
    case purchases = "Purchases"
    case sales = "Sales"

    var id: Self { self }
    var symbol: String {
        switch self {
        case .files: "archivebox"
        case .mine: "folder"
        case .purchases: "cart"
        case .sales: "receipt"
        }
    }
}

struct VaultView: View {
    @EnvironmentObject private var engine: KachdEngine
    var selection: Binding<VaultFilter>? = nil
    @State private var localFilter: VaultFilter = .files
    @State private var importing = false
    @State private var uploading = false
    @State private var reporting = false
    @State private var reason = ""
    @State private var file: VaultFileItem?
    @State private var community = ""
    @State private var caption = ""
    @State private var pending: DestructiveAction?
    var body: some View {
        let filter = selection ?? $localFilter
        return Page(title: selection == nil ? "Vault" : filter.wrappedValue.rawValue) {
            #if os(macOS)
            uploadButton
            #else
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    switcher(filter)
                    uploadButton
                }
                VStack(alignment: .leading, spacing: 8) {
                    switcher(filter)
                    uploadButton
                }
            }
            #endif
            Hairline()
            if filter.wrappedValue == .files || filter.wrappedValue == .mine {
                Loaded(key: filter.wrappedValue.rawValue, fetch: { try await files(filter.wrappedValue) }) { rows in
                    if rows.isEmpty { empty(filter) }
                    ForEach(rows) { item in
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: item.contentType.hasPrefix("image/") ? "photo" : "doc")
                                    .foregroundStyle(KachdTheme.inkSecondary).frame(width: 40, height: 40)
                                    .background(KachdTheme.surface3, in: .rect(cornerRadius: 8, style: .continuous))
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(item.title).font(KachdTheme.title)
                                    Text(item.filename).font(KachdTheme.caption).foregroundStyle(KachdTheme.inkSecondary).lineLimit(1)
                                }
                                Spacer()
                            }
                            ViewThatFits(in: .horizontal) {
                                HStack { filePills(item) }
                                VStack(alignment: .leading) { filePills(item) }
                            }
                            ViewThatFits(in: .horizontal) {
                                HStack { fileActions(item) }
                                VStack(alignment: .leading) { fileActions(item) }
                            }
                        }.card()

                    }
                }
            } else if filter.wrappedValue == .sales {
                Loaded(fetch: { try await engine.call(.listVaultSales).rows("vaultSales") as [VaultSaleRecord] }) { rows in
                    if rows.isEmpty { empty(filter) }
                    ForEach(rows) { r in receipt(r.fileTitle, r.buyerUsername, r.amountCents, r.currency) }
                }
            } else {
                Loaded(fetch: { try await engine.call(.listVaultPurchases).rows("vaultPurchases") as [VaultPurchaseRecord] }) { rows in
                    if rows.isEmpty { empty(filter) }
                    ForEach(rows) { r in
                        HStack {
                            receipt(r.fileTitle, r.sellerUsername, r.amountCents, r.currency)
                            if r.canDownload { download(r.fileId, filename: "") }
                        }
                    }
                }
            }
        }
        .confirmDestructive($pending)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { importFile($0, filter: filter) }
        .sheet(item: $file) { item in
            SheetPage(title: reporting ? "Report File" : "Share to Channel") {
                Text(item.title).font(KachdTheme.section)
                if reporting {
                    TextField("Reason", text: $reason).field()
                    Button("Submit Report") { engine.perform {
                        let body = CreateReportRequest(communityId: item.communityId, targetType: "file", targetId: item.id, reason: reason)
                        _ = try await engine.rest("/api/v1/vault/files/\(item.id)/report", method: "POST", body: JSONEncoder().encode(body)); file = nil
                    } }.buttonStyle(KachdButtonStyle(.primary)).disabled(reason.isEmpty)
                } else {
                    Loaded(fetch: { try await engine.call(.listCommunities).rows("communities") as [CommunitySummary] }) { rows in
                        let allowed = rows.filter {
                            $0.joined
                        }
                        Menu {
                            ForEach(allowed) { row in
                                Button {
                                    community = row.id
                                } label: { Label(row.name, systemImage: row.id == community ? "checkmark" : "person.3") }
                            }
                        } label: { Label(allowed.first { $0.id == community }?.name ?? "Choose Community", systemImage: "person.3") }
                            .disabled(allowed.isEmpty)
                    }
                    if !community.isEmpty {
                        TextField("Caption", text: $caption).field()
                        Loaded(key: community, fetch: { try await engine.call(.listChannels(communityId: community)).rows("channels") as [ChannelInfo] }) { rows in
                            ForEach(rows.filter { !$0.isVoiceChannel }) { channel in
                                Button {
                                    engine.perform {
                                        try await engine.mutate(.shareVaultFile(fileId: item.id, channelId: channel.id, caption: caption))
                                        file = nil
                                    }
                                } label: {
                                    InfoRow(icon: "number", title: channel.name)
                                }.buttonStyle(PressRowStyle())
                            }
                        }
                    }
                }
            }
        }
    }
    @ViewBuilder private func fileActions(_ item: VaultFileItem) -> some View {
        if item.canDownload { download(item.id, filename: item.filename) }
        if item.canShare {
            Button("Share to Channel") { reporting = false; community = ""; caption = ""; file = item }
                .buttonStyle(KachdButtonStyle(.secondary))
        }
        if item.ownerId == engine.bootstrap?.user.id {
            Button("Delete Vault File", role: .destructive) {
                pending = DestructiveAction(label: "Delete Vault File", detail: item.title) {
                    engine.perform {
                        try await engine.rest("/api/v1/vault/files/\(item.id)", method: "DELETE")
                        engine.revision += 1
                    }
                }
            }.buttonStyle(KachdButtonStyle(.danger))
        } else if engine.bootstrap?.capabilities.fileReports == true {
            Button("Report") { reporting = true; reason = ""; file = item }.buttonStyle(KachdButtonStyle(.ghost))
        }
    }

    private func download(_ id: String, filename: String) -> some View {
        DownloadButton(path: "/api/v1/vault/files/\(id)/download", filename: filename, vaultFileId: id)
    }

    @ViewBuilder private func filePills(_ file: VaultFileItem) -> some View {
        let type = file.contentType.split(separator: "/").first?.capitalized ?? "File"
        StatusPill(text: "\(type) · \(ByteCountFormatter.string(fromByteCount: file.sizeBytes, countStyle: .file))")
        StatusPill(text: file.priceCents == 0 ? "Free" : price(file.priceCents, file.currency), tint: file.priceCents == 0 ? KachdTheme.inkSecondary : KachdTheme.ink)
        Text("^[\(file.downloadCount) download](inflect: true)").font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary)
    }

    private func price(_ cents: Int64, _ currency: String) -> String {
        (Decimal(cents) / 100).formatted(.currency(code: currency))
    }

    private func empty(_ filter: Binding<VaultFilter>) -> some View {
        let tab = filter.wrappedValue
        return Empty(title: "No \(tab == .mine ? "uploads" : tab.rawValue.lowercased()) yet",
                     icon: tab.symbol, action: tab == .files || tab == .mine ? nil : "View Files") {
            filter.wrappedValue = .files
        }
    }

    private func switcher(_ filter: Binding<VaultFilter>) -> some View {
        KachdSegmentedControl(label: "Vault", options: VaultFilter.allCases.map { ($0, $0.rawValue) }, selection: filter)
            .frame(maxWidth: 460)
    }

    private var uploadButton: some View {
        Button { importing = true } label: {
            Label(uploading ? "Uploading…" : "Upload to Vault", systemImage: "arrow.up.doc")
        }
        .buttonStyle(KachdButtonStyle(.primary))
        .disabled(uploading || engine.bootstrap?.capabilities.vaultFiles != true)
    }

    private func files(_ filter: VaultFilter) async throws -> [VaultFileItem] {
        if filter == .mine { return try await engine.rest("/api/v1/vault/files?scope=mine").rows("vaultFiles") }
        return try await engine.call(.listVaultFiles).rows("vaultFiles")
    }

    private func importFile(_ result: Result<URL, Error>, filter: Binding<VaultFilter>) {
        guard !uploading, engine.bootstrap?.capabilities.vaultFiles == true else { return }
        uploading = true
        engine.perform {
            defer { uploading = false }
            let file = try result.get()
            let access = file.startAccessingSecurityScopedResource()
            defer { if access { file.stopAccessingSecurityScopedResource() } }
            let upload = try PickedUpload(file)
            let origin = engine.origin
            let title = String(file.deletingPathExtension().lastPathComponent.prefix(200))
            let request = VaultUploadRequest(title: title.isEmpty ? upload.filename : title, filename: upload.filename,
                                             contentType: upload.contentType, sizeBytes: upload.sizeBytes)
            let created: VaultUploadTicket = try await engine.rest("/api/v1/vault/files", method: "POST",
                body: JSONEncoder().encode(request)).decode()
            do {
                try await upload.put(created.uploadUrl, origin: origin)
            } catch {
                if engine.origin == origin {
                    _ = try? await engine.rest("/api/v1/vault/files/\(created.file.id)", method: "DELETE")
                }
                throw error
            }
            guard engine.origin == origin else { throw CancellationError() }
            try await engine.rest("/api/v1/vault/files/\(created.file.id)/confirm", method: "POST", body: Data("{}".utf8))
            filter.wrappedValue = .mine
            engine.revision += 1
        }
    }

    private func receipt(_ title: String, _ user: String, _ cents: Int64, _ currency: String) -> some View {
        InfoRow(icon: "receipt", title: title, detail: "\(user) · \(price(cents, currency))")
    }
}


private struct VaultUploadRequest: Encodable {
    let title: String
    let filename: String
    let contentType: String
    let sizeBytes: Int64
}

private struct VaultUploadTicket: Decodable {
    let file: VaultFileItem
    let uploadUrl: String
}
