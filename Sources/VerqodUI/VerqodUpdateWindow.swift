import AppKit
import SwiftUI
import Verqod

/// A finished update window: search, offer, first-time setup, progress,
/// cancelling and every problem, in English and Turkish.
///
///     let updates = VerqodUpdateWindow(updater: updater) { await store.saveAndReadBack() }
///     updates.checkForUpdates()     // from the "Check for Updates…" menu item
///     updates.checkDaily()          // optional, once at launch
///
/// Nothing is installed without a click on the install button.
@MainActor
public final class VerqodUpdateWindow: NSObject, NSWindowDelegate {
    private let model: UpdateModel
    private var window: NSWindow?
    private var recovery: RecoveryModel?
    private var recoveryWindow: NSWindow?
    private var daily: Task<Void, Never>?

    /// - Parameters:
    ///   - appName: The name people know. By default the app's display name.
    ///   - releaseNotes: A page about the offered version, if you have one.
    ///   - save: Store everything and check that it can be read back. Return
    ///     false if anything is in doubt; then nothing is installed.
    public init(updater: VerqodUpdater, appName: String? = nil, texts: UpdateTexts = .preferred(),
                releaseNotes: ((VerqodUpdateOffer) -> URL?)? = nil, save: @escaping @MainActor () async -> Bool) {
        let info = Bundle.main.infoDictionary ?? [:]
        let name = appName ?? info["CFBundleDisplayName"] as? String ?? info["CFBundleName"] as? String ?? ProcessInfo.processInfo.processName
        model = UpdateModel(updater: updater, texts: texts, app: name, installedVersion: info["CFBundleShortVersionString"] as? String ?? "",
                            defaults: .standard, releaseNotes: releaseNotes, save: save)
    }
    deinit { daily?.cancel() }

    /// Shows the window and looks for a new version.
    @objc public func checkForUpdates(_ sender: Any? = nil) {
        show()
        guard model.isIdle else { return }
        Task { await model.check() }
    }

    /// Looks once a day while the app runs, and opens the window only for a new
    /// version that the user has not skipped. Ask people first if your app is
    /// otherwise silent on the network.
    public func checkDaily() {
        daily?.cancel()
        daily = Task { [weak self] in
            while !Task.isCancelled {
                if let model = self?.model, self?.window?.isVisible != true, await model.checkQuietly() { self?.show() }
                try? await Task.sleep(nanoseconds: 3_600_000_000_000)
            }
        }
    }

    /// One sentence after an interrupted update was cleared up, or nil. Show it once after launch.
    public var repairMessage: String? {
        switch model.updater.repair {
        case .keptPreviousVersion: return String(format: model.texts.keptPreviousVersion, model.installedVersion)
        case .finishedUpdate: return String(format: model.texts.finishedUpdate, model.installedVersion)
        case nil: return nil
        }
    }

    /// For `VerqodUpdater.Launch.recovery`. `open` starts the app as usual, without updates.
    public func showRecovery(open: @escaping @MainActor () -> Void) {
        let recovery = RecoveryModel(updater: model.updater, texts: model.texts, app: model.app) { [weak self] in
            self?.recoveryWindow?.close()
            self?.recoveryWindow = nil
            open()
        }
        self.recovery = recovery
        let window = make(RecoveryView(model: recovery), closable: false)
        recoveryWindow = window
        present(window)
    }

    private func show() {
        let window = self.window ?? make(UpdateView(model: model) { [weak self] in self?.window?.close() }, closable: true)
        self.window = window
        present(window)
    }
    private func make(_ view: some View, closable: Bool) -> NSWindow {
        let controller = NSHostingController(rootView: view)
        controller.sizingOptions = .preferredContentSize
        let window = NSWindow(contentViewController: controller)
        window.styleMask = closable ? [.titled, .closable] : [.titled]
        window.title = model.texts.title
        window.isReleasedWhenClosed = false
        window.delegate = closable ? self : nil
        window.center()
        return window
    }
    private func present(_ window: NSWindow) {
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    /// Closing the window means cancelling. It stays until that is safe.
    public func windowShouldClose(_ sender: NSWindow) -> Bool {
        if model.updater.phase.canCancel { model.updater.cancel() }
        return model.screen != .working
    }
}
