import SwiftUI
#if os(iOS)
import UIKit
#endif

@main
struct KachdApp: App {
    @StateObject private var engine = KachdEngine()
    @State private var ready = false

    init() {
        #if os(iOS)
        let appearance = UITabBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = UIColor(KachdTheme.canvasDeep)
        appearance.shadowColor = UIColor(KachdTheme.hairline)
        for items in [appearance.stackedLayoutAppearance, appearance.inlineLayoutAppearance, appearance.compactInlineLayoutAppearance] {
            items.normal.iconColor = UIColor(KachdTheme.inkMuted)
            items.normal.titleTextAttributes = [.foregroundColor: UIColor(KachdTheme.inkMuted)]
            items.selected.iconColor = UIColor(KachdTheme.primary)
            items.selected.titleTextAttributes = [.foregroundColor: UIColor(KachdTheme.primary)]
        }
        UITabBar.appearance().standardAppearance = appearance
        UITabBar.appearance().scrollEdgeAppearance = appearance
        #endif
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if !ready {
                    VStack(spacing: 8) {
                        KachdMark(size: 44).padding(.bottom, 12)
                        SkeletonRow(avatar: false)
                        SkeletonRow(avatar: false)
                    }
                    .card(padding: 24).frame(maxWidth: 400).padding(20)
                    .accessibilityElement(children: .ignore).accessibilityLabel("Restoring session")
                } else if engine.bootstrap != nil {
                    MainShellView()
                } else {
                    SignInView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            #if os(macOS)
            .frame(minWidth: 860, minHeight: 540)
            #endif
            .background(KachdTheme.canvas)
            .environmentObject(engine)
            .preferredColorScheme(.dark)
            .tint(KachdTheme.primary)
            .modifier(KachdBodyTypography())
            .foregroundStyle(KachdTheme.ink)
            .monospacedDigit()
            .task { if !ready { await engine.start(); ready = true } }
            .kachdFeedback(.error, trigger: engine.errorFeedback)
            .safeAreaInset(edge: .top, spacing: 0) {
                if let error = engine.error {
                    InlineError(message: error) { engine.error = nil }
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(KachdTheme.canvas)
                }
            }
        }
        #if os(macOS)
        .defaultSize(width: 1180, height: 780)
        #endif
    }
}
