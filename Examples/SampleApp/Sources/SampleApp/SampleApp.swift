import SwiftUI
import Verqod

/// A one-note app that updates itself. Copy the parts marked "Verqod".
@main
enum SampleApp {
    @MainActor static func main() {
        let app = NSApplication.shared, delegate = AppDelegate(), menu = NSMenu(), item = NSMenuItem(), items = NSMenu()
        items.addItem(NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        item.submenu = items
        menu.addItem(item)
        app.mainMenu = menu
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var updater: VerqodUpdater?
    private var window: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Verqod: decide how to start before opening any data.
        do { updater = try VerqodUpdater.sealed() } catch {
            // Damaged, or only half replaced. Opening data now could harm it.
            return show(DamagedView())
        }
        switch updater?.launch() ?? .normal {
        case .normal: showMain()
        case .recovery: showRecovery()
        case .mustQuit: exit(0)
        case .confirming:
            Task {
                // Read only. If this version turns out broken, the old one must still find its data.
                let healthy = (try? Note.load()) != nil
                if await updater!.confirmLaunch(healthy: healthy) { showMain() } else { showRecovery() }
            }
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func showMain() { show(MainView(updater: updater)) }
    private func showRecovery() {
        guard let updater else { return }
        show(RecoveryView(updater: updater) { [weak self] in self?.showMain() })
    }
    private func show(_ view: some View) {
        let window = self.window ?? NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = "Verqod Sample"
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: view.padding(24).frame(width: 460))
        window.setContentSize(window.contentView!.fittingSize)
        if self.window == nil { window.center() }
        self.window = window
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
    }
}

/// The app's data: one line of text in one file.
enum Note {
    private static var file: URL {
        URL.applicationSupportDirectory.appending(path: (Bundle.main.bundleIdentifier ?? "verqod-sample") + "/note.txt")
    }
    /// An app that never saved has an empty note. A file that can't be read is an error, not an empty note.
    static func load() throws -> String {
        guard FileManager.default.fileExists(atPath: file.path) else { return "" }
        return try String(contentsOf: file, encoding: .utf8)
    }
    static func save(_ text: String) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: file, atomically: true, encoding: .utf8)
    }
}

struct MainView: View {
    let updater: VerqodUpdater?
    @State private var text = (try? Note.load()) ?? ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Version \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?")").font(.title2)
            TextField("Your note", text: $text).onSubmit { try? Note.save(text) }
            Divider()
            if let updater {
                UpdateView(updater: updater) {
                    // Verqod: save, then read back. Any doubt stops the update.
                    (try? Note.save(text)) != nil && (try? Note.load()) == text
                }
            } else {
                Text("This build has no sealed configuration, so updates are off.").foregroundStyle(.secondary)
            }
        }
    }
}

/// Verqod: a small update view. Everything here follows a click by the user.
struct UpdateView: View {
    @ObservedObject var updater: VerqodUpdater
    let save: @MainActor () async -> Bool
    @State private var offer: VerqodUpdateOffer?
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !message.isEmpty { Text(message).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if updater.problem == .protectionNotSetUp {
                    Button("Set Up Updates…") { run { try await updater.performProtectionOperation(.provision); message = "Updates are set up on this Mac." } }
                }
                if let offer {
                    Button("Install \(offer.version) & Restart") { run { message = "Installing \(offer.version)…"; try await updater.install(offer, save: save) } }
                }
                Button("Check for Updates") { run { try await check() } }
                if updater.phase.canCancel { Button("Cancel") { updater.cancel() } }
                Link("Download Page", destination: updater.manualDownload)
            }.disabled(updater.phase != .idle && !updater.phase.canCancel)
        }
    }
    private func check() async throws {
        offer = nil
        switch try await updater.check() {
        case .available(let found): offer = found; message = "Version \(found.version) is available."
        case .upToDate, .noInstallableUpdate: message = "You have the newest version."
        case .requiresNewerOS(let version): message = "The new version needs macOS \(version)."
        }
    }
    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        Task { do { try await work() } catch { message = Self.explain(updater.problem ?? .failed) } }
    }
    private static func explain(_ problem: VerqodUpdater.Problem) -> String {
        switch problem {
        case .protectionNotSetUp: return "Updates need a one-time setup on this Mac. macOS will ask you to approve it."
        case .protectionNeedsRepair, .protectionUnavailable: return "Update protection is not available. Nothing was changed."
        case .manualDownloadNeeded: return "This copy can't replace itself. Use the download page."
        case .workDidNotFinish: return "The app was still busy, so the update was postponed."
        case .couldNotSave: return "Your note could not be saved safely, so nothing was installed."
        case .cancelled: return "Cancelled. Nothing was installed."
        case .outcomeUnknown: return "The update did not finish. Quit and open the app again."
        case .busy, .notReady, .failed: return "That didn't work. Nothing was installed."
        }
    }
}

struct DamagedView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("This copy of the app is damaged. Your note was not touched. Please download the app again.").fixedSize(horizontal: false, vertical: true)
            Link("Download Page", destination: URL(string: "https://github.com/OnurrUgur/verqod")!) // your own page here
        }
    }
}

struct RecoveryView: View {
    @ObservedObject var updater: VerqodUpdater
    let open: () -> Void
    @State private var message = "The last update was not finished. Your note is still here."

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(message).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Open Without Updating") { if updater.continueWithoutFinishing() { open() } else { message = "The update is still running. Try again in a moment." } }
                Button("Verify & Finish") {
                    Task {
                        do { try await updater.finishRecovery(); message = "Done. Quit and open the app again." }
                        catch { message = "The installed app could not be verified. Download it again, then retry." }
                    }
                }
                Link("Download Page", destination: updater.manualDownload)
            }
        }
    }
}
