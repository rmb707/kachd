import SwiftUI
import Combine
import CoreText
import QuickLook
#if os(macOS)
import AppKit
#else
import UIKit
#endif

enum KachdTheme {
    static let canvasDeep = color("#08090B")
    static let canvas = color("#0C0D10")
    static let surface1 = color("#111216")
    static let surface2 = color("#16181D")
    static let surface3 = color("#1E2028")
    static let surface4 = color("#262934")

    static let hairline = Color.white.opacity(0.07)
    static let hairlineTop = Color.white.opacity(0.12)
    static let hairlineStrong = Color.white.opacity(0.16)

    static let primary = color("#5E6AD2")
    static let primaryHover = color("#7480E8")
    static let primaryPressed = color("#4B56BA")
    static let primaryTint = primary.opacity(0.14)
    static let primaryRing = primary.opacity(0.45)
    static let onPrimary = color("#FFFFFF")
    static let actionInverse = color("#F7F8F8")
    static let actionInversePressed = color("#E2E4E9")
    static let onActionInverse = color("#090A0D")

    static let ink = color("#F4F5F7")
    static let inkSecondary = color("#A6ABB8")
    static let inkMuted = color("#6B7080")
    static let inkDisabled = color("#454957")

    static let statusOnline = color("#3DD68C")
    static let statusEncrypted = color("#7C88EC")
    static let statusWarning = color("#F5B841")
    static let statusDanger = color("#EF6461")

    static let heading = display(32, relativeTo: .largeTitle)
    static let title = display(17, relativeTo: .headline)
    static let author = Font.custom("Inter-Regular", size: 14, relativeTo: .body).weight(.medium)
    static let section = Font.custom("Inter-Regular", size: 15, relativeTo: .headline).weight(.semibold)
    static let small = Font.custom("Inter-Regular", size: 13, relativeTo: .subheadline)
    static let caption = Font.custom("Inter-Regular", size: 12, relativeTo: .caption)
    static let eyebrow = Font.custom("Inter-Regular", size: 11, relativeTo: .caption2).weight(.semibold)
    static let mono = Font.system(size: 12, design: .monospaced).monospacedDigit()
    static let monoSmall = Font.system(size: 11, weight: .medium, design: .monospaced).monospacedDigit()
    #if os(macOS)
    static let bodySize: CGFloat = 14
    static let iconTarget: CGFloat = 30
    #else
    static let bodySize: CGFloat = 15
    static let iconTarget: CGFloat = 44
    #endif

    static func bodyFont(size: CGFloat) -> Font {
        let features = ["calt", "kern", "liga", "ss03"].map { tag in
            [kCTFontOpenTypeFeatureTag as String: tag, kCTFontOpenTypeFeatureValue as String: 1] as [String: Any]
        }
        let attributes: [String: Any] = [
            kCTFontNameAttribute as String: "Inter-Regular",
            kCTFontFeatureSettingsAttribute as String: features
        ]
        let descriptor = CTFontDescriptorCreateWithAttributes(attributes as CFDictionary)
        return Font(CTFontCreateWithFontDescriptor(descriptor, size, nil)).monospacedDigit()
    }

    static func display(_ size: CGFloat, relativeTo style: Font.TextStyle) -> Font {
        .custom("SpaceGrotesk-Light", size: size, relativeTo: style).weight(.semibold)
    }

    static func color(_ hex: String) -> Color {
        let value = Int(hex.dropFirst(), radix: 16)!
        return Color(red: Double(value >> 16) / 255, green: Double(value >> 8 & 255) / 255,
                     blue: Double(value & 255) / 255)
    }
}

struct KachdBodyTypography: ViewModifier {
    @ScaledMetric(relativeTo: .body) private var bodySize = KachdTheme.bodySize

    func body(content: Content) -> some View {
        content.font(KachdTheme.bodyFont(size: bodySize))
    }
}

struct Hairline: View {
    @Environment(\.displayScale) private var scale
    var vertical = false

    var body: some View {
        Rectangle().fill(KachdTheme.hairline)
            .frame(width: vertical ? 1 / scale : nil, height: vertical ? nil : 1 / scale)
            .accessibilityHidden(true)
    }
}

struct MonolithCard: ViewModifier {
    @Environment(\.displayScale) private var scale

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .background(KachdTheme.surface2, in: shape)
            .overlay {
                shape.strokeBorder(KachdTheme.hairline, lineWidth: 1 / scale)
                    .overlay {
                        shape.strokeBorder(KachdTheme.hairlineTop, lineWidth: 1 / scale)
                            .mask(alignment: .top) {
                                LinearGradient(colors: [.white, .clear], startPoint: .top, endPoint: .bottom)
                                    .frame(height: 9)
                            }
                    }
                    .allowsHitTesting(false)
            }
    }
}

struct KachdKeycap: View {
    let key: String

    var body: some View {
        Text(key).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary)
            .padding(.horizontal, 5).frame(height: 20)
            .background(KachdTheme.surface3, in: .rect(cornerRadius: 4, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(KachdTheme.hairlineTop))
            .accessibilityHidden(true)
    }
}

struct KachdButtonStyle: ButtonStyle {
    enum Variant { case inverse, primary, secondary, ghost, danger }
    var variant: Variant
    var height: CGFloat?
    var iconOnly: Bool

    init(_ variant: Variant, height: CGFloat? = nil, iconOnly: Bool = false) {
        self.variant = variant
        self.height = height
        self.iconOnly = iconOnly
    }

    func makeBody(configuration: Configuration) -> some View {
        Control(configuration: configuration, style: self)
    }

    private struct Control: View {
        let configuration: ButtonStyle.Configuration
        let style: KachdButtonStyle
        @Environment(\.isEnabled) private var enabled
        @Environment(\.isFocused) private var focused
        @Environment(\.accessibilityReduceMotion) private var reduceMotion
        @Environment(\.displayScale) private var scale
        @State private var hovered = false

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: style.variant == .ghost ? 6 : 8, style: .continuous)
            configuration.label
                .font(KachdTheme.small.weight(style.variant == .inverse ? .semibold : .medium))
                .foregroundStyle(ink)
                .padding(.horizontal, style.iconOnly ? 0 : style.variant == .ghost ? 10 : 14)
                .frame(width: style.iconOnly ? KachdTheme.iconTarget : nil,
                       height: style.height ?? (style.iconOnly ? KachdTheme.iconTarget : defaultHeight))
                .background(fill, in: shape)
                .overlay { shape.strokeBorder(focused ? KachdTheme.primary : border, lineWidth: 1 / scale).allowsHitTesting(false) }
                .focusEffectDisabled()
                .contentShape(Rectangle())
                .scaleEffect(configuration.isPressed && !reduceMotion && !style.iconOnly ? 0.98 : 1)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.1), value: configuration.isPressed)
                .onHover { hovered = $0 }
        }

        private var defaultHeight: CGFloat {
            #if os(macOS)
            style.variant == .ghost ? 30 : 34
            #else
            44
            #endif
        }

        private var ink: Color {
            guard enabled else { return KachdTheme.inkDisabled }
            switch style.variant {
            case .inverse: return KachdTheme.onActionInverse
            case .primary: return KachdTheme.onPrimary
            case .secondary: return KachdTheme.ink
            case .ghost: return KachdTheme.inkSecondary
            case .danger: return KachdTheme.statusDanger
            }
        }

        private var fill: Color {
            let pressed = configuration.isPressed
            guard enabled else { return style.variant == .ghost ? .clear : KachdTheme.surface3 }
            switch style.variant {
            case .inverse: return pressed ? KachdTheme.actionInversePressed : hovered ? .white : KachdTheme.actionInverse
            case .primary: return pressed ? KachdTheme.primaryPressed : hovered ? KachdTheme.primaryHover : KachdTheme.primary
            case .secondary: return pressed || hovered ? KachdTheme.surface4 : KachdTheme.surface3
            case .ghost: return pressed || hovered ? KachdTheme.surface3 : .clear
            case .danger: return KachdTheme.statusDanger.opacity(pressed || hovered ? 0.22 : 0.12)
            }
        }

        private var border: Color {
            switch style.variant {
            case .secondary: return KachdTheme.hairline
            case .danger: return KachdTheme.statusDanger.opacity(0.28)
            default: return .clear
            }
        }
    }
}

struct KachdSegmentedControl<Value: Hashable>: View {
    let label: String
    let options: [(Value, String)]
    @Binding var selection: Value

    var body: some View {
        HStack(spacing: 4) {
            ForEach(options.indices, id: \.self) { index in
                let (value, title) = options[index]
                let selected = value == selection
                Button {
                    selection = value
                } label: {
                    Text(title)
                        .font(KachdTheme.small.weight(selected ? .semibold : .medium))
                        .foregroundStyle(selected ? KachdTheme.ink : KachdTheme.inkSecondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 6)
                        .frame(maxWidth: .infinity, minHeight: KachdTheme.iconTarget)
                        .background(selected ? KachdTheme.surface3 : .clear, in: .rect(cornerRadius: 6, style: .continuous))
                        .contentShape(Rectangle())
                }
                .buttonStyle(PressRowStyle())
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(KachdTheme.canvas, in: .rect(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(KachdTheme.hairline))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
        .kachdFeedback(.selection, trigger: selection)
    }
}

struct KachdTextFieldStyle: ViewModifier {
    var focused: Bool
    @Environment(\.displayScale) private var scale

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        content.textFieldStyle(.plain).focusEffectDisabled()
            .foregroundStyle(KachdTheme.ink)
            .tint(KachdTheme.primary)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .frame(minHeight: KachdTheme.iconTarget + 8)
            .background(focused ? KachdTheme.surface2 : KachdTheme.canvas, in: shape)
            .overlay { shape.strokeBorder(focused ? KachdTheme.primary : KachdTheme.hairline, lineWidth: 1 / scale).allowsHitTesting(false) }
            .overlay { shape.stroke(focused ? KachdTheme.primaryRing : .clear, lineWidth: 2 / scale).allowsHitTesting(false) }
    }
}

private struct FocusedField: ViewModifier {
    @FocusState private var focused: Bool
    func body(content: Content) -> some View {
        content.focused($focused).modifier(KachdTextFieldStyle(focused: focused))
    }
}

extension View {
    func card(padding inset: CGFloat = 16) -> some View {
        padding(inset).frame(maxWidth: .infinity, alignment: .leading).modifier(MonolithCard())
    }

    func field() -> some View { modifier(FocusedField()) }

    func insetRow(leading: CGFloat = 16, height: CGFloat = 60) -> some View {
        padding(.horizontal, 16).padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: height, alignment: .leading)
            .contentShape(Rectangle())
            .overlay(alignment: .bottom) { Hairline().padding(.leading, leading).allowsHitTesting(false) }
    }
}

struct WorkspaceHeader<Title: View, Actions: View>: View {
    @ViewBuilder var title: Title
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(spacing: 8) {
            title
            Spacer(minLength: 0)
            actions
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 52)
        .background(KachdTheme.surface1)
        .overlay(alignment: .bottom) { Hairline() }
    }
}

struct Page<Content: View>: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.workspaceDestination) private var destination
    let title: String
    var spacing: CGFloat = 12
    var inset: CGFloat = 16
    var surface = KachdTheme.surface1
    @ViewBuilder var content: Content

    var body: some View {
        VStack(spacing: 0) {
            #if os(macOS)
            if !title.isEmpty && title != destination?.rawValue {
                WorkspaceHeader { Text(title).font(KachdTheme.title).tracking(-0.25).lineLimit(1) } actions: { EmptyView() }
            }
            #endif
            ScrollView {
                LazyVStack(alignment: .leading, spacing: spacing) { content }
                    .padding(inset)
                    .frame(maxWidth: 1120)
                    .frame(maxWidth: .infinity)
            }
            .refreshable { await engine.refresh() }
            .frame(maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(surface)
        #if os(iOS)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(surface, for: .navigationBar)
        #endif
    }
}

struct SheetDestination {
    let presented: Binding<Bool>
    let view: () -> AnyView

    init<Item, Detail: View>(item: Binding<Item?>, @ViewBuilder detail: @escaping (Item) -> Detail) {
        presented = Binding(get: { item.wrappedValue != nil }, set: { if !$0 { item.wrappedValue = nil } })
        view = {
            if let value = item.wrappedValue { return AnyView(detail(value)) }
            return AnyView(EmptyView())
        }
    }
}

struct SheetPage<Content: View>: View {
    @EnvironmentObject private var engine: KachdEngine
    @Environment(\.dismiss) private var dismiss
    let title: String
    var destination: SheetDestination? = nil
    var embedded = false
    var close: (() -> Void)? = nil
    @ViewBuilder var content: Content

    var body: some View {
        let page = NavigationStack {
            Group {
                if let destination {
                    Page(title: title, surface: KachdTheme.surface2) { content }
                        .navigationDestination(isPresented: destination.presented, destination: destination.view)
                } else {
                    Page(title: title, surface: KachdTheme.surface2) { content }
                }
            }
                .toolbar {
                    Button("Done") { if let close { close() } else { dismiss() } }
                        .buttonStyle(KachdButtonStyle(.ghost))
                        .keyboardShortcut(.cancelAction)
                }
        }
        #if os(macOS)
        .frame(minWidth: embedded ? nil : 500, idealWidth: embedded ? nil : 540,
               minHeight: embedded ? nil : 520, idealHeight: embedded ? nil : 560)
        #else
        .presentationDetents([.medium, .large])
        .presentationCornerRadius(16)
        #endif
        page.safeAreaInset(edge: .top, spacing: 0) {
            if let error = engine.error {
                InlineError(message: error) { engine.error = nil }
                    .padding(.horizontal, 12).padding(.vertical, 6)
                    .background(KachdTheme.surface2)
            }
        }
    }
}

struct Loaded<Value, Content: View>: View {
    @EnvironmentObject private var engine: KachdEngine
    var key = ""
    var compact = false
    var skeletons = 1
    var fetch: () async throws -> Value
    @ViewBuilder var content: (Value) -> Content
    @State private var value: Value?
    @State private var failure: String?
    @State private var retries = 0

    var body: some View {
        Group {
            if let failure, !compact {
                VStack(alignment: .leading, spacing: 8) {
                    InlineError(message: failure) { self.failure = nil }
                    Button("Try Again") { retries += 1 }.buttonStyle(KachdButtonStyle(.secondary))
                    if let value { content(value) }
                }
            } else if let value {
                content(value)
            } else if !compact {
                VStack(spacing: 0) {
                    ForEach(0..<skeletons, id: \.self) { _ in SkeletonRow() }
                }
                .accessibilityElement(children: .ignore).accessibilityLabel("Loading")
            }
        }
        .onChange(of: key) { value = nil; failure = nil }
        .task(id: "\(key)|\(retries)") {
            let (revisions, continuation) = AsyncStream<Int>.makeStream(bufferingPolicy: .bufferingNewest(1))
            let observation = engine.$revision.sink { _ = continuation.yield($0) }
            defer { observation.cancel(); continuation.finish() }
            for await _ in revisions {
                do {
                    let next = try await fetch()
                    try Task.checkCancellation()
                    value = next
                    failure = nil
                } catch is CancellationError {
                    return
                } catch {
                    if !Task.isCancelled { failure = error.localizedDescription }
                }
            }
        }
    }
}

struct SkeletonRow: View {
    var avatar = true

    var body: some View {
        HStack(spacing: 12) {
            if avatar { Circle().frame(width: 36, height: 36) }
            VStack(alignment: .leading, spacing: 8) {
                RoundedRectangle(cornerRadius: 4, style: .continuous).frame(width: 92, height: 10)
                RoundedRectangle(cornerRadius: 4, style: .continuous).frame(maxWidth: 180).frame(height: 8)
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(KachdTheme.surface3)
        .insetRow()
        .accessibilityLabel("Loading")
    }
}

struct InlineError: View {
    let message: String
    var dismiss: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle")
            Text(message).font(KachdTheme.small).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Spacer(minLength: 0)
            if let dismiss {
                Button(action: dismiss) { Image(systemName: "xmark").accessibilityLabel("Dismiss error") }
                    .buttonStyle(KachdButtonStyle(.ghost, iconOnly: true))
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .foregroundStyle(KachdTheme.statusDanger)
        .background(KachdTheme.statusDanger.opacity(0.12), in: .rect(cornerRadius: 8, style: .continuous))
    }
}

struct InfoRow: View {
    let icon: String
    let title: String
    var detail = ""
    var count: Int64 = 0

    var body: some View {
        HStack(spacing: 12) {
            if icon == "number" {
                Text("#").font(KachdTheme.mono).foregroundStyle(KachdTheme.inkMuted).frame(width: 20)
            } else {
                Image(systemName: icon).foregroundStyle(KachdTheme.inkSecondary).frame(width: 20)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(KachdTheme.author)
                if !detail.isEmpty { Text(detail).font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.inkSecondary) }
            }
            Spacer(minLength: 0)
            UnreadBadge(count: count)
        }
        .insetRow(leading: 48, height: 48)
    }
}

private let internetDate = ISO8601DateFormatter()
private let fractionalInternetDate: ISO8601DateFormatter = {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter
}()

func messageDate(_ stamp: String) -> Date? {
    fractionalInternetDate.date(from: stamp) ?? internetDate.date(from: stamp)
}

func localDay(_ stamp: String) -> Date {
    messageDate(stamp).map { Calendar.current.startOfDay(for: $0) } ?? .distantPast
}

func formatTime(_ stamp: String) -> String {
    messageDate(stamp)?.formatted(date: .omitted, time: .shortened) ?? ""
}

func formatDayHeader(_ stamp: String) -> String {
    guard let date = messageDate(stamp) else { return "" }
    if Calendar.current.isDateInToday(date) { return "Today" }
    if Calendar.current.isDateInYesterday(date) { return "Yesterday" }
    return date.formatted(.dateTime.month(.abbreviated).day().year())
}

func formatRelative(_ stamp: String) -> String {
    guard let date = messageDate(stamp) else { return "" }
    let now = Date.now
    let elapsed = max(0, now.timeIntervalSince(date))
    let calendar = Calendar.current
    if elapsed < 60 { return "now" }
    if elapsed < 3600 { return "\(Int(elapsed / 60))m" }
    if calendar.isDateInToday(date) { return "\(Int(elapsed / 3600))h" }
    if calendar.isDateInYesterday(date) { return "Yesterday" }
    let days = calendar.dateComponents([.day], from: calendar.startOfDay(for: date), to: calendar.startOfDay(for: now)).day ?? 0
    if (2..<7).contains(days) { return date.formatted(.dateTime.weekday(.abbreviated)) }
    if calendar.isDate(date, equalTo: now, toGranularity: .year) {
        return date.formatted(.dateTime.month(.abbreviated).day())
    }
    return date.formatted(.dateTime.year().month(.abbreviated).day())
}

func compactCount(_ count: Int64) -> String {
    guard count >= 1_000 else { return count.formatted() }
    for (unit, suffix) in [(1_000_000_000.0, "B"), (1_000_000, "M"), (1_000, "k")] where Double(count) >= unit {
        return (Double(count) / unit).formatted(.number.grouping(.never).precision(.fractionLength(0...1))) + suffix
    }
    return count.formatted()
}

enum KachdFeedback {
    case selection, success, error, light, medium
}

extension View {
    @ViewBuilder func kachdFeedback<T: Equatable>(_ feedback: KachdFeedback, trigger: T) -> some View {
        #if os(iOS)
        let value: SensoryFeedback = switch feedback {
        case .selection: .selection
        case .success: .success
        case .error: .error
        case .light: .impact(weight: .light)
        case .medium: .impact(weight: .medium)
        }
        sensoryFeedback(value, trigger: trigger)
        #else
        self
        #endif
    }
}

struct SelectRow: View {
    let title: String
    let selected: Bool

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            if selected { Image(systemName: "checkmark").foregroundStyle(KachdTheme.primary) }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 48)
        .background(selected ? KachdTheme.primaryTint : .clear, in: .rect(cornerRadius: 8, style: .continuous))
        .contentShape(Rectangle())
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

private struct WorkspaceDestinationKey: EnvironmentKey {
    static let defaultValue: Destination? = nil
}

extension EnvironmentValues {
    var workspaceDestination: Destination? {
        get { self[WorkspaceDestinationKey.self] }
        set { self[WorkspaceDestinationKey.self] = newValue }
    }
}

struct KachdMark: View {
    let size: CGFloat

    var body: some View {
        Image("Logo").resizable().scaledToFit()
            .frame(width: size, height: size)
            .background(KachdTheme.surface3, in: .rect(cornerRadius: 8, style: .continuous))
            .clipShape(.rect(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(KachdTheme.hairlineTop))
            .accessibilityHidden(true)
    }
}

struct LiveDot: View {
    var color = KachdTheme.statusOnline
    var online = true
    var body: some View {
        Circle().fill(color).frame(width: 7, height: 7)
            .accessibilityLabel(online ? "Online" : "Connecting")
    }
}

struct PresenceAvatar: View {
    let name: String
    let size: CGFloat
    var online: Bool? = nil
    var square = false
    var cutout = KachdTheme.surface1

    var body: some View {
        let initials = name.split(whereSeparator: { $0.isWhitespace }).prefix(2)
            .compactMap(\.first).map(String.init).joined().uppercased()
        let shape = RoundedRectangle(cornerRadius: square ? 8 : size / 2, style: .continuous)
        Text(initials.isEmpty ? "?" : initials)
            .font(KachdTheme.display(size * 0.38, relativeTo: .caption))
            .foregroundStyle(KachdTheme.ink)
            .lineLimit(1).minimumScaleFactor(0.7)
            .frame(width: size, height: size)
            .background(KachdTheme.surface3, in: shape)
            .overlay { shape.strokeBorder(KachdTheme.hairlineStrong) }
            .overlay(alignment: .bottomTrailing) {
                if online == true {
                    Circle().fill(KachdTheme.statusOnline)
                        .frame(width: size * 0.25, height: size * 0.25)
                        .padding(2)
                        .background(cutout, in: Circle())
                        .offset(x: 1, y: 1)
                }
            }
            .accessibilityHidden(true)
    }
}

struct UnreadBadge: View {
    let count: Int64
    var body: some View {
        if count > 0 {
            Text(count > 99 ? "99+" : "\(count)").font(KachdTheme.monoSmall).foregroundStyle(KachdTheme.onPrimary)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(KachdTheme.primary, in: Capsule())
                .accessibilityLabel("\(count) unread")
        }
    }
}

struct StatusPill: View {
    let text: String
    var icon: String? = nil
    var tint = KachdTheme.inkSecondary

    var body: some View {
        HStack(spacing: 5) {
            if let icon { Image(systemName: icon) }
            Text(text)
        }
        .font(KachdTheme.monoSmall).foregroundStyle(tint)
        .padding(.horizontal, 7).padding(.vertical, 4)
        .background(KachdTheme.surface3, in: .rect(cornerRadius: 4, style: .continuous))
    }
}

struct EncryptionBadge: View {
    let label: String

    var body: some View {
        Label(label, systemImage: "lock.fill")
            .font(KachdTheme.monoSmall)
            .foregroundStyle(KachdTheme.statusEncrypted)
            .padding(.horizontal, 7).padding(.vertical, 4)
            .background(KachdTheme.statusEncrypted.opacity(0.12), in: .rect(cornerRadius: 4, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(KachdTheme.statusEncrypted.opacity(0.24)))
    }
}

func copyText(_ text: String) {
    #if os(macOS)
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
    #else
    UIPasteboard.general.string = text
    #endif
}

struct Empty: View {
    let title: String
    let icon: String
    var action: String? = nil
    var perform: (() -> Void)? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon).font(KachdTheme.section)
            if let action, let perform {
                Button(action, action: perform).buttonStyle(KachdButtonStyle(.secondary))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
    }
}

struct SearchField: View {
    let prompt: String
    @Binding var text: String
    var autofocus = false
    var submit: (() -> Void)? = nil
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(KachdTheme.inkMuted)
            TextField(prompt, text: $text, prompt: Text(prompt).foregroundStyle(KachdTheme.inkMuted))
                .focused($focused)
                .onSubmit { submit?() }
            if !text.isEmpty {
                Button { text = "" } label: {
                    Label("Clear Search", systemImage: "xmark.circle").labelStyle(.iconOnly)
                        .frame(width: KachdTheme.iconTarget, height: KachdTheme.iconTarget)
                        .contentShape(Rectangle())
                }.buttonStyle(PressRowStyle()).foregroundStyle(KachdTheme.inkSecondary)
            }
        }
        .modifier(KachdTextFieldStyle(focused: focused))
        .task { if autofocus { focused = true } }
    }
}

#if os(macOS)
struct WorkspaceRowStyle: ButtonStyle {
    let active: Bool

    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration, active: active)
    }

    private struct Row: View {
        let configuration: ButtonStyle.Configuration
        let active: Bool
        @Environment(\.isEnabled) private var enabled
        @Environment(\.isFocused) private var focused
        @Environment(\.displayScale) private var scale
        @State private var hovered = false

        var body: some View {
            configuration.label
                .foregroundStyle(enabled ? (active || hovered ? KachdTheme.ink : KachdTheme.inkSecondary) : KachdTheme.inkMuted)
                .overlay {
                    if focused { RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(KachdTheme.primary, lineWidth: 1 / scale) }
                }
                .focusEffectDisabled()
                .background {
                    if hovered || configuration.isPressed {
                        RoundedRectangle(cornerRadius: 6, style: .continuous).fill(configuration.isPressed ? KachdTheme.surface4 : KachdTheme.surface2)
                    }
                }
                .onHover { hovered = $0 }
        }
    }
}

extension View {
    func sidebarSelection(_ active: Bool) -> some View {
        font(KachdTheme.small.weight(active ? .semibold : .regular))
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .background(active ? KachdTheme.surface3 : .clear, in: .rect(cornerRadius: 6, style: .continuous))
            .overlay(alignment: .leading) {
                if active { Capsule().fill(KachdTheme.primary).frame(width: 2, height: 16) }
            }
            .contentShape(Rectangle())
    }
}
#endif

struct PressRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(configuration.isPressed ? KachdTheme.surface3 : .clear, in: .rect(cornerRadius: 6, style: .continuous))
    }
}


struct DownloadButton: View {
    @EnvironmentObject private var engine: KachdEngine
    let path: String
    let filename: String
    var label = "Download"
    var icon = "arrow.down.to.line"
    var vaultFileId: String? = nil
    @State private var busy = false
    @State private var localFile: URL?
    @State private var preview: URL?

    var body: some View {
        Button {
            busy = true
            engine.perform {
                defer { busy = false }
                let name: String
                if let vaultFileId, filename.isEmpty {
                    let file: VaultFileItem = try await engine.rest("/api/v1/vault/files/\(vaultFileId)").decode()
                    name = file.filename
                } else {
                    name = filename
                }
                localFile = try await engine.download(path, filename: name)
                if vaultFileId != nil { engine.refresh() }
            }
        } label: {
            Label(busy ? "Downloading…" : label, systemImage: icon)
        }
        .buttonStyle(KachdButtonStyle(.secondary))
        .disabled(busy)
        .sheet(isPresented: Binding(get: { localFile != nil }, set: { if !$0 { localFile = nil } })) {
            if let file = localFile {
                SheetPage(title: file.lastPathComponent) {
                    Button("Preview") { preview = file }.buttonStyle(KachdButtonStyle(.secondary))
                    ShareLink(item: file) { Label("Share or Save", systemImage: "square.and.arrow.up") }
                        .buttonStyle(KachdButtonStyle(.primary))
                }
                .quickLookPreview($preview)
            }
        }
    }
}


struct DestructiveAction {
    let label: String
    var detail: String? = nil
    let run: () -> Void
}

extension View {
    func confirmDestructive(_ action: Binding<DestructiveAction?>) -> some View {
        confirmationDialog(action.wrappedValue?.label ?? "",
                           isPresented: Binding(get: { action.wrappedValue != nil }, set: { if !$0 { action.wrappedValue = nil } }),
                           titleVisibility: .visible, presenting: action.wrappedValue) { pending in
            Button(pending.label, role: .destructive, action: pending.run)
        } message: { pending in
            if let detail = pending.detail { Text(detail) }
        }
    }
}

@MainActor
func copyAndReset(_ text: String, copied: Binding<Bool>, feedback: Binding<Int>) {
    copyText(text)
    copied.wrappedValue = true
    feedback.wrappedValue += 1
    let current = feedback.wrappedValue
    Task { @MainActor in
        try? await Task.sleep(for: .milliseconds(1500))
        if feedback.wrappedValue == current { copied.wrappedValue = false }
    }
}


struct AdaptiveRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        #if os(macOS)
        WorkspaceRowStyle(active: false).makeBody(configuration: configuration)
        #else
        PressRowStyle().makeBody(configuration: configuration)
        #endif
    }
}
