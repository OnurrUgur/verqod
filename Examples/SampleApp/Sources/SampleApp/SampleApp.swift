import SwiftUI
import Verqod
import VerqodUI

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
    private var updates: VerqodUpdateWindow?
    private var window: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Verqod: decide how to start before opening any data.
        do { updater = try VerqodUpdater.sealed() } catch {
            // Damaged, or only half replaced. Opening data now could harm it.
            return show(DamagedView())
        }
        if let updater {
            updates = VerqodUpdateWindow(updater: updater, appName: "Verqod Sample") {
                // Verqod: save, then read back. Any doubt stops the update.
                let text = NoteStore.shared.text
                return (try? Note.save(text)) != nil && (try? Note.load()) == text
            }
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

    private func showMain() { show(MainView(updates: updates)) }
    private func showRecovery() { updates?.showRecovery { [weak self] in self?.showMain() } }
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

@MainActor
final class NoteStore: ObservableObject {
    static let shared = NoteStore()
    @Published var text = (try? Note.load()) ?? ""
}

struct MainView: View {
    let updates: VerqodUpdateWindow?
    @ObservedObject private var note = NoteStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Version \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?")").font(.title2)
            TextField("Your note", text: $note.text).onSubmit { try? Note.save(note.text) }
            Divider()
            if let updates {
                if let message = updates.repairMessage { Text(message) }
                Button("Check for Updates…") { updates.checkForUpdates() }
            } else {
                Text("This build has no sealed configuration, so updates are off.").foregroundStyle(.secondary)
            }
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
