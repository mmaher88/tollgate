import SwiftUI
import UIKit

/// Sends a problem report: what happened, the state of the app and the recent logs, filed
/// as an issue on the app's GitHub repository. Copying the report instead needs no token.
struct ReportView: View {
    @EnvironmentObject private var tunnel: TunnelController
    @EnvironmentObject private var lists: ListUpdater
    @EnvironmentObject private var certificate: CertificateManager
    @State private var details = ""
    @State private var includeLogs = true
    @State private var includeActivity = true
    /// Looked up in the keychain when the screen comes into sight (see `onAppear`).
    @State private var hasToken = false
    @State private var tokenInput = ""
    @State private var working = false
    @State private var outcome: Outcome?

    private enum Outcome {
        case sent(number: Int, url: URL)
        case copied
        case failed(String)
    }

    private var repository: String { GitHubIssues.repository ?? "the app's repository" }

    private var described: Bool {
        !details.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        Form {
            Section {
                TextEditor(text: $details)
                    .frame(minHeight: 120)
            } header: {
                Text("What happened?")
            } footer: {
                Text("What you did, what you expected and what you saw. Name the site or the app if one is involved.")
            }

            Section {
                Toggle("Logs of the app and the tunnel", isOn: $includeLogs)
                Toggle("Recent blocks", isOn: $includeActivity)
            } header: {
                Text("Sent with it")
            } footer: {
                Text("The build, the device, the settings and the counters are always sent. Reports are public: each one is filed as an issue on github.com/\(repository), and the logs and blocks name sites this \(UIDevice.current.model) contacted.")
            }

            Section {
                Button {
                    Task { await send() }
                } label: {
                    HStack {
                        Label("Send report", systemImage: "paperplane.fill")
                        if working {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(!hasToken || !described || working)
                Button("Copy report", systemImage: "doc.on.doc") {
                    Task { await copy() }
                }
                .disabled(!described || working)
                outcomeRow
            } footer: {
                if !hasToken {
                    Text("Sending needs a GitHub token, below. Copying does not.")
                }
            }

            Section {
                if hasToken {
                    LabeledContent("Token", value: "Saved")
                    Button("Remove token", role: .destructive) {
                        ReportToken.delete()
                        hasToken = false
                    }
                } else {
                    SecureField("Paste the token", text: $tokenInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Save token") {
                        hasToken = ReportToken.save(tokenInput.trimmingCharacters(in: .whitespacesAndNewlines))
                        tokenInput = ""
                    }
                    .disabled(tokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    if let url = URL(string: "https://github.com/settings/personal-access-tokens/new") {
                        Link("Create a token on GitHub", destination: url)
                    }
                }
            } header: {
                Text("GitHub token")
            } footer: {
                Text("A fine-grained token that may only write issues: repository access to \(repository) alone, and the Issues permission set to Read and write. It is kept in this \(UIDevice.current.model)'s keychain.")
            }
        }
        .formScreen(compactTitle: .inline)
        .navigationTitle("Report a problem")
        // The sidebar keeps this screen alive; the token may have been saved or removed in
        // the copy of it under Settings.
        .onAppear { hasToken = ReportToken.load() != nil }
    }

    @ViewBuilder
    private var outcomeRow: some View {
        switch outcome {
        case .sent(let number, let url):
            Link("Sent as issue #\(number)", destination: url)
        case .copied:
            Text("Copied. Paste it where you report the problem.")
                .foregroundStyle(.secondary)
        case .failed(let message):
            Text(message)
                .font(.footnote)
                .foregroundStyle(.red)
        case nil:
            EmptyView()
        }
    }

    private func report() async -> ProblemReport {
        await ProblemReport.make(details: details, includeLogs: includeLogs, includeActivity: includeActivity,
                                 tunnel: tunnel, lists: lists, certificate: certificate)
    }

    private func send() async {
        guard let token = ReportToken.load() else {
            hasToken = false
            return
        }
        working = true
        defer { working = false }
        do {
            let filed = try await GitHubIssues.file(await report(), token: token)
            outcome = .sent(number: filed.number, url: filed.url)
            details = ""
        } catch {
            outcome = .failed(error.localizedDescription)
        }
    }

    private func copy() async {
        working = true
        defer { working = false }
        UIPasteboard.general.string = await report().text
        outcome = .copied
    }
}
