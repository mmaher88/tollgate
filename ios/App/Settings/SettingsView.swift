import SwiftUI
import UIKit

struct SettingsView: View {
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var tunnel: TunnelController
    @State private var cosmeticFiltering = CoreConfig.load().cosmeticFiltering
    @State private var pauseVideos = CoreConfig.load().pauseVideos
    @State private var allowCount = 0
    @State private var passthroughCount = 0
    @State private var enabledLists = 0
    @AppStorage(ConnectivityAssist.noticeDismissedKey) private var connectivityAssistNoticeDismissed = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink {
                        FilterListsView()
                    } label: {
                        LabeledContent {
                            Text("\(enabledLists) enabled")
                        } label: {
                            SettingsLabel(title: "Filter lists", systemImage: "checklist", color: .teal)
                        }
                    }
                    NavigationLink {
                        MyRulesView()
                    } label: {
                        SettingsLabel(title: "My rules", systemImage: "pencil.and.list.clipboard", color: .indigo)
                    }
                    Toggle(isOn: $cosmeticFiltering) {
                        SettingsLabel(title: "Hide page elements", systemImage: "eye.slash.fill", color: .purple)
                    }
                    .onChange(of: cosmeticFiltering) { _, enabled in applyCosmeticFiltering(enabled) }
                    Toggle(isOn: $pauseVideos) {
                        SettingsLabel(title: "Keep videos paused", systemImage: "pause.fill", color: .cyan)
                    }
                    .onChange(of: pauseVideos) { _, enabled in applyPauseVideos(enabled) }
                } header: {
                    Text("Blocking")
                } footer: {
                    Text("Lists update automatically about once a day. Hiding page elements removes what the lists name on a page, such as the space an ad left or a cookie notice, and answers the notices that have to be answered, on sites loaded through HTTPS filtering. Keeping videos paused stops the videos of those sites from starting by themselves: one starts when you tap it. Silent clips that loop still play, and videos inside apps are not reached.")
                }

                Section {
                    NavigationLink {
                        HostListEditor.allowedSites
                    } label: {
                        LabeledContent {
                            Text(allowCount, format: .number)
                        } label: {
                            SettingsLabel(title: "Allowed sites", systemImage: "checkmark.shield.fill", color: .green)
                        }
                    }
                    NavigationLink {
                        HostListEditor.neverFiltered
                    } label: {
                        LabeledContent {
                            Text(passthroughCount, format: .number)
                        } label: {
                            SettingsLabel(title: "Never filtered", systemImage: "lock.open.fill", color: .orange)
                        }
                    }
                    NavigationLink {
                        PinsView()
                    } label: {
                        SettingsLabel(title: "Learned certificate pins", systemImage: "pin.fill", color: .pink)
                    }
                } header: {
                    Text("Exceptions")
                }

                // The Home notice's advice stays here after it is dismissed.
                if ConnectivityAssist.isAvailable {
                    Section {
                        Button {
                            connectivityAssistNoticeDismissed = false
                        } label: {
                            SettingsLabel(title: "Show the notice on Home", systemImage: "wifi.exclamationmark", color: .blue)
                        }
                        .disabled(!connectivityAssistNoticeDismissed)
                    } header: {
                        Text("Connectivity Assist")
                    } footer: {
                        Text(ConnectivityAssist.advice)
                    }
                }

                Section {
                    NavigationLink {
                        DiagnosticsView()
                    } label: {
                        SettingsLabel(title: "Diagnostics", systemImage: "waveform.path.ecg", color: .gray)
                    }
                    NavigationLink {
                        ReportView()
                    } label: {
                        SettingsLabel(title: "Report a problem", systemImage: "exclamationmark.bubble.fill", color: .red)
                    }
                } header: {
                    Text("Support")
                } footer: {
                    Text("Tollgate \(AppBuild.version), build \(AppBuild.label)")
                }
            }
            .formScreen(isTab: true)
            .navigationTitle("Settings")
            // On the List, so it also runs when a pushed editor pops back.
            .onAppear(perform: reload)
        }
    }

    /// Saves the setting and restarts the tunnel with it, as for HTTPS filtering.
    private func applyCosmeticFiltering(_ enabled: Bool) {
        var config = CoreConfig.load()
        guard config.cosmeticFiltering != enabled else { return }
        config.cosmeticFiltering = enabled
        do {
            try config.save()
        } catch {
            tunnel.showError("Hide page elements: \(error.localizedDescription)")
            cosmeticFiltering = !enabled
            return
        }
        Task { await tunnel.restartIfRunning() }
    }

    /// Saves the setting and restarts the tunnel with it, as for HTTPS filtering.
    private func applyPauseVideos(_ enabled: Bool) {
        var config = CoreConfig.load()
        guard config.pauseVideos != enabled else { return }
        config.pauseVideos = enabled
        do {
            try config.save()
        } catch {
            tunnel.showError("Keep videos paused: \(error.localizedDescription)")
            pauseVideos = !enabled
            return
        }
        Task { await tunnel.restartIfRunning() }
    }

    private func reload() {
        let config = CoreConfig.load()
        cosmeticFiltering = config.cosmeticFiltering
        pauseVideos = config.pauseVideos
        allowCount = config.allowlist.count
        passthroughCount = config.passthrough.count
        let settings = ListSettings.load()
        // A custom copy of an enabled built-in list feeding the same file is skipped, so it
        // does not count (see ListSettings.builtInDuplicate).
        enabledLists = FilterLists.defaults.filter(settings.isEnabled).count
            + settings.custom.filter { settings.builtInDuplicate(of: $0) == nil }.count
    }
}

/// A row's title with its coloured symbol, as in the Settings app.
struct SettingsLabel: View {
    var title: LocalizedStringKey
    var systemImage: String
    var color: Color

    var body: some View {
        Label {
            Text(title).foregroundStyle(.primary)
        } icon: {
            IconBadge(systemImage: systemImage, color: color, size: 29)
        }
    }
}

/// The version and build of the app as the owner reads them.
enum AppBuild {
    static var version: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
    }

    /// "<CI run number> (<short commit>)", or "1 (local)" for a local build.
    static var label: String {
        let info = Bundle.main.infoDictionary
        let number = info?["CFBundleVersion"] as? String ?? "?"
        let commit = info?["TollgateBuildCommit"] as? String ?? "?"
        return "\(number) (\(commit))"
    }
}

// MARK: - Filter lists

struct FilterListsView: View {
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var tunnel: TunnelController
    /// Read when the screen comes into sight, not when it is made: where there is a
    /// sidebar the screen is made at launch, and again whenever the tabs are.
    @State private var settings = ListSettings()
    @State private var adding = false
    @State private var saveError: String?

    var body: some View {
        List {
            Section {
                Button {
                    Task {
                        // Changes compile from the cached lists; "Update now" downloads.
                        let compiled: Bool
                        if lists.pendingSettingsChange {
                            compiled = await lists.applySettings()
                        } else {
                            compiled = await lists.update()
                        }
                        if compiled { await tunnel.listsUpdated() }
                    }
                } label: {
                    HStack {
                        Label(lists.pendingSettingsChange ? "Apply changes now" : "Update now",
                              systemImage: lists.pendingSettingsChange ? "checkmark.circle" : "arrow.clockwise")
                        Spacer()
                        if lists.isBusy { ProgressView() }
                    }
                }
                .disabled(lists.isBusy)
                if case let .downloading(done, total) = lists.state {
                    ProgressView(value: Double(done), total: Double(max(total, 1)))
                }
                StatusLine(text: statusText, tone: lists.state.isFailure ? .failure : .plain)
                ForEach(lists.warnings, id: \.self) { warning in
                    StatusLine(text: warning, tone: .warning)
                }
                if let saveError {
                    StatusLine(text: "Not saved: \(saveError)", tone: .failure)
                }
            }

            Section("Built-in") {
                ForEach(FilterLists.defaults) { list in
                    Toggle(isOn: Binding(
                        get: { settings.isEnabled(list) },
                        set: { enabled in
                            settings.disabledDefaults.removeAll { $0 == list.id }
                            if !enabled { settings.disabledDefaults.append(list.id) }
                            save()
                        }
                    )) {
                        Label {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(list.name)
                                Text(list.target == .dns ? "Domains" : "Requests and page elements")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: list.target == .dns ? "network" : "doc.text.magnifyingglass")
                                .foregroundStyle(list.target == .dns ? Palette.domains : Palette.requests)
                        }
                    }
                }
            }

            Section("Added by you") {
                ForEach(settings.custom) { list in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(list.name)
                        Text("\(list.kind.label) · \(list.url)")
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        if let builtIn = settings.builtInDuplicate(of: list) {
                            Text("Not used: the same list as the built-in \(builtIn.name). You can delete it.")
                                .font(.caption).foregroundStyle(.orange)
                        }
                    }
                }
                .onDelete { offsets in
                    settings.custom.remove(atOffsets: offsets)
                    save()
                }
                Button("Add a list", systemImage: "plus") { adding = true }
            }
        }
        .formScreen()
        .animation(.settle, value: lists.state)
        .navigationTitle("Filter lists")
        // The sidebar keeps this screen alive, so it can be older than what is on disk:
        // My rules, or the copy of this screen under Settings, may have saved since.
        .onAppear { settings = ListSettings.load() }
        // The updater saved a corrected list type: show it, and keep the next save here
        // from writing the old type back.
        .onChange(of: lists.settingsRevision) { _, _ in settings = ListSettings.load() }
        .sheet(isPresented: $adding) {
            AddListView { list in
                settings.custom.append(list)
                save()
            }
        }
    }

    private var statusText: String {
        switch lists.state {
        case let .downloading(done, total): return "Downloading \(done + 1) of \(total)"
        case .compiling: return "Compiling"
        case let .failed(message): return "Update failed: \(message)"
        case .idle:
            if lists.pendingSettingsChange { return "Changes are not applied yet." }
            let updated = lists.lastUpdated?.formatted(date: .abbreviated, time: .shortened)
            if lists.lastAttemptPartial, let attempt = lists.lastAttempt {
                var text = "Checked \(attempt.formatted(date: .abbreviated, time: .shortened)); some lists could not be downloaded and are retried hourly."
                if let updated { text += " All lists were last updated \(updated)." }
                return text
            }
            if let updated { return "Updated \(updated)" }
            return lists.compiled ? "Installed" : "Not downloaded yet"
        }
    }

    /// Saves what this screen edits, the switches and the added lists, onto what is on disk
    /// now, so that rules saved by My rules since this screen loaded are not written back.
    private func save() {
        var current = ListSettings.load()
        current.disabledDefaults = settings.disabledDefaults
        current.custom = settings.custom
        do {
            try current.save()
            settings = current
            saveError = nil
            lists.settingsChanged()
        } catch {
            saveError = error.localizedDescription
        }
    }
}

struct AddListView: View {
    let onAdd: (CustomList) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""
    @State private var kind: CustomList.Kind = .requestRules

    private var valid: Bool {
        guard let parsed = URL(string: url.trimmingCharacters(in: .whitespaces)) else { return false }
        return parsed.scheme?.lowercased() == "https" && parsed.host != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name", text: $name)
                    TextField("https://example.com/list.txt", text: $url)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section {
                    Picker("Type", selection: $kind) {
                        ForEach(CustomList.Kind.allCases) { Text($0.label).tag($0) }
                    }
                } footer: {
                    Text("Request rules use adblock syntax and filter requests (HTTPS sites need HTTPS filtering). Domain rules and hosts files block names for every app. If the downloaded list turns out to be a hosts file, or adblock rules when you picked Hosts file, its type is corrected.")
                }
            }
            .navigationTitle("Add a list")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        let trimmed = url.trimmingCharacters(in: .whitespaces)
                        let title = name.trimmingCharacters(in: .whitespaces)
                        onAdd(CustomList(name: title.isEmpty ? (URL(string: trimmed)?.host ?? trimmed) : title,
                                         url: trimmed, kind: kind))
                        dismiss()
                    }
                    .disabled(!valid)
                }
            }
        }
    }
}

struct MyRulesView: View {
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var tunnel: TunnelController
    /// Read when the screen first comes into sight (see `onAppear`).
    @State private var text = ""
    @State private var saved = true
    @State private var saveError: String?
    /// True while `text` is being replaced by what is on disk, which is not an edit.
    @State private var reloading = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("One rule per line in adblock syntax, for example ||ads.example.com^ to block a domain or @@||example.com^ to allow one.")
                .font(.footnote).foregroundStyle(.secondary)
                .padding(.horizontal, 4)
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .scrollContentBackground(.hidden)
                .padding(10)
                .background(Palette.card, in: .rect(cornerRadius: 18))
                .onChange(of: text) { _, _ in
                    if reloading { reloading = false } else { saved = false }
                }
            StatusLine(text: status, tone: saveError != nil || lists.state.isFailure ? .failure : .plain)
                .padding(.horizontal, 4)
        }
        .padding(.horizontal)
        .padding(.bottom, 8)
        .frame(maxWidth: Column.readable)
        .frame(maxWidth: .infinity)
        .background { CanvasBackground() }
        .screenTitle()
        .navigationTitle("My rules")
        // The sidebar keeps this screen alive; rules without unsaved edits are shown as
        // they are on disk now.
        .onAppear {
            guard saved else { return }
            let stored = ListSettings.load().myRules
            if stored != text {
                reloading = true
                text = stored
            }
        }
        .toolbar {
            Button(saved && lists.pendingSettingsChange ? "Retry" : "Save") {
                var settings = ListSettings.load()
                settings.myRules = text
                do {
                    try settings.save()
                } catch {
                    saveError = error.localizedDescription
                    return
                }
                saveError = nil
                saved = true
                lists.settingsChanged()
                Task {
                    if await lists.applySettings() { await tunnel.listsUpdated() }
                }
            }
            .disabled((saved && !lists.pendingSettingsChange) || lists.isBusy)
        }
    }

    private var status: String {
        if let saveError { return "Not saved: \(saveError)" }
        switch lists.state {
        case .downloading, .compiling: return "Applying"
        case let .failed(message): return "Not applied yet: \(message)"
        case .idle:
            if !saved { return "Not saved" }
            return lists.pendingSettingsChange ? "Saved, not applied yet" : "Active"
        }
    }
}

extension ListUpdater.State {
    var isFailure: Bool {
        if case .failed = self { return true }
        return false
    }
}

// MARK: - Host lists

/// Edits one list of host patterns in config.json, validated by the core's own parser.
struct HostListEditor: View {
    let title: String
    let explanation: String
    let keyPath: WritableKeyPath<CoreConfig, [String]>

    @EnvironmentObject private var tunnel: TunnelController
    @State private var patterns: [String] = []
    @State private var draft = ""
    @State private var error: String?

    /// Sites where nothing is blocked.
    static var allowedSites: HostListEditor {
        HostListEditor(
            title: "Allowed sites",
            explanation: "Nothing is blocked on these sites or for these domains. Use *.example.com for a site and all its subdomains.",
            keyPath: \.allowlist)
    }

    /// Hosts whose HTTPS connections are never decrypted.
    static var neverFiltered: HostListEditor {
        HostListEditor(
            title: "Never filtered",
            explanation: "HTTPS connections to these hosts are never decrypted. Apple services, banks and apps that pin certificates are already on a built-in list.",
            keyPath: \.passthrough)
    }

    var body: some View {
        List {
            Section {
                HStack {
                    TextField("*.example.com", text: $draft)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .onSubmit(add)
                    // Borderless, so a tap elsewhere in the row does not add the draft.
                    Button("Add", action: add)
                        .buttonStyle(.borderless)
                        .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if let error {
                    StatusLine(text: error, tone: .failure)
                }
            } footer: {
                Text(explanation)
            }
            Section {
                ForEach(patterns, id: \.self) { pattern in
                    Text(pattern)
                        .font(.body.monospaced())
                }
                .onDelete { offsets in
                    patterns.remove(atOffsets: offsets)
                    save()
                }
            }
        }
        .formScreen()
        .animation(.settle, value: patterns)
        .navigationTitle(title)
        .onAppear { patterns = CoreConfig.load()[keyPath: keyPath] }
    }

    private func add() {
        let pattern = draft.trimmingCharacters(in: .whitespaces).lowercased()
        guard !pattern.isEmpty else { return }
        do {
            try validateHostPattern(pattern: pattern)
        } catch {
            self.error = "Not a valid host pattern"
            return
        }
        error = nil
        draft = ""
        guard !patterns.contains(pattern) else { return }
        patterns.append(pattern)
        save()
    }

    private func save() {
        var config = CoreConfig.load()
        config[keyPath: keyPath] = patterns
        do {
            try config.save()
            Task { await tunnel.restartIfRunning() }
        } catch {
            self.error = "Could not save: \(error.localizedDescription)"
        }
    }
}

// MARK: - Learned pins

struct PinsView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @State private var pins: [PinEntry] = []
    @State private var error: String?

    var body: some View {
        List {
            Section {
                if pins.isEmpty {
                    Text("None yet").foregroundStyle(.secondary)
                }
                ForEach(pins) { pin in
                    LabeledContent {
                        Text(pin.date.formatted(date: .abbreviated, time: .omitted))
                    } label: {
                        Text(pin.host)
                            .font(.body.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .onDelete { offsets in
                    forget(offsets.map { pins[$0].host })
                }
            } footer: {
                Text("Apps that reject the Tollgate certificate are passed through automatically, for up to 30 days at a time. Forget a host to filter it again.")
            }
            if !pins.isEmpty {
                Button(role: .destructive) {
                    forget(pins.map(\.host))
                } label: {
                    DestructiveLabel("Forget all", systemImage: "trash")
                }
            }
            if let error {
                StatusLine(text: error, tone: .failure)
            }
        }
        .formScreen()
        .animation(.settle, value: pins)
        .navigationTitle("Learned pins")
        .task { await reload() }
        .refreshable { await reload() }
    }

    /// The core keeps a learned pin for 30 days at most; older entries are still stored but no
    /// longer applied, so they are not shown. A host passed through for a day only is left out
    /// by the core itself once its day is over.
    private static let pinLifetime: TimeInterval = 30 * 24 * 60 * 60
    /// The core also ignores a pin learned more than an hour ahead of its clock (one learned
    /// while the date was set forward), so it is not shown either. Matches
    /// CLOCK_TOLERANCE_SECS in core/crates/policy/src/policy.rs.
    private static let clockTolerance: TimeInterval = 60 * 60

    private func show(_ entries: [PinEntry]) {
        let now = Date()
        pins = entries.filter {
            let age = now.timeIntervalSince($0.date)
            return age >= -Self.clockTolerance && age < Self.pinLifetime
        }
    }

    private func reload() async {
        switch await tunnel.pins() {
        case let .engine(running):
            show(running)
            error = nil
        case .storedFile:
            guard let directory = AppGroup.coreDirectory else { return }
            do {
                show(try storedLearnedPins(dataDir: directory.path)
                    .map { PinEntry(host: $0.host, learnedAt: $0.learnedAt) })
                error = nil
            } catch {
                self.error = "Could not read pins: \(error.localizedDescription)"
            }
        case .unavailable:
            error = "Protection is restarting; pull to refresh in a moment."
        }
    }

    private func forget(_ hosts: [String]) {
        Task {
            switch await tunnel.forgetPins(hosts) {
            case .done:
                error = nil
            case .editStoredFile:
                guard let directory = AppGroup.coreDirectory else { return }
                do {
                    _ = try forgetStoredPins(dataDir: directory.path, hosts: hosts)
                    error = nil
                } catch {
                    self.error = "Could not update pins: \(error.localizedDescription)"
                }
            case .unavailable:
                error = "Protection is restarting; try again in a moment."
                return
            }
            await reload()
        }
    }
}
