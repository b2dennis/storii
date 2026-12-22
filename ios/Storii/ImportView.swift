import StoriiCore
import SwiftUI
import UniformTypeIdentifiers

/// Importing a file exported by another password manager or a browser.
struct ImportView: View {
    @Environment(AppModel.self) private var model
    @State private var choosing = false
    @State private var reading = false
    @State private var parsed: Import.Parsed?
    @State private var plan: Import.Plan?
    @State private var fileName = ""
    @State private var failure: String?
    @State private var imported: Int?

    /// .pux isn't a type the system knows, hence .data.
    private static let types: [UTType] = [.json, .commaSeparatedText, .zip, .plainText, .data]

    var body: some View {
        Form {
            Section {
                Button(parsed == nil && imported == nil ? "Choose a file" : "Choose another file") { choosing = true }.disabled(reading || model.busy)
                if reading { HStack(spacing: 12) { ProgressView(); Text("Reading \(fileName)…").foregroundStyle(.secondary) } }
                if let failure { Text(failure).foregroundStyle(.red) }
                if let n = imported {
                    Label("Imported \(n == 1 ? "1 item" : "\(n) items").", systemImage: "checkmark.circle.fill")
                    Text("Delete \(fileName) now: the passwords in it aren't encrypted.").font(.footnote)
                }
            } footer: {
                Text("Bitwarden (.json, not encrypted), 1Password (.1pux), and password files (.csv) from Google, Chrome, Edge, " +
                     "Firefox, Safari and others. Nothing is saved until you've seen what will be imported, and importing twice adds nothing twice.")
            }
            if let plan, let parsed {
                ImportSummary(plan: plan, parsed: parsed, source: fileName) {
                    imported = $0
                    self.plan = nil
                    self.parsed = nil
                }
            }
        }
        .navigationTitle("Import")
        .fileImporter(isPresented: $choosing, allowedContentTypes: Self.types) { result in
            guard case .success(let url) = result else { return }
            Task { await read(url) }
        }
    }

    private func read(_ url: URL) async {
        parsed = nil
        plan = nil
        failure = nil
        imported = nil
        fileName = url.lastPathComponent
        reading = true
        defer { reading = false }
        do {
            let p = try await Task.detached {
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > 100 << 20 {
                    throw StoriiError("This file is too large to be a password export.")
                }
                return try FileImport.parse(Data(contentsOf: url))
            }.value
            plan = Import.build(existing: model.items, p, newId: { UUID().uuidString.lowercased() })
            parsed = p
        } catch {
            failure = error.localizedDescription
        }
    }
}

/// What an import would do, and the button that does it: sections for a Form.
struct ImportSummary: View {
    let plan: Import.Plan
    let parsed: Import.Parsed
    /// Where it comes from: "the other app" or the file's name.
    let source: String
    /// Called with the number of imported items.
    let done: (Int) -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        let adds = plan.count(.add), usernames = plan.count(.username), skipped = plan.count(.skip)
        Section {
            if adds > 0 { LabeledContent("New", value: "\(adds)") }
            if usernames > 0 { LabeledContent("Usernames filled in", value: "\(usernames)") }
            if skipped > 0 { LabeledContent("Already in storii", value: "\(skipped)") }
            if plan.count(.invalid) > 0 { LabeledContent("Left out: no password", value: "\(plan.count(.invalid))") }
        } footer: {
            Text(parsed.count == 0 ? "storii found nothing to import in \(source)."
                : "\(parsed.count == 1 ? "1 item" : "\(parsed.count) items") from \(source). Importing again later adds nothing twice.")
        }
        let changes = plan.lines.filter { $0.action == .add || $0.action == .username }
        if !changes.isEmpty {
            Section("To import") {
                ForEach(Array(changes.enumerated()), id: \.offset) { _, line in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(line.name)
                        let detail = [line.site, line.action == .username ? "adds the username" : "",
                                      line.differs ? "another password than the one saved" : ""].filter { !$0.isEmpty }
                        if !detail.isEmpty { Text(detail.joined(separator: " · ")).font(.footnote).foregroundStyle(.secondary) }
                    }
                }
            }
        }
        if !parsed.failed.isEmpty {
            Section("Can't be imported") {
                ForEach(Array(parsed.failed.enumerated()), id: \.offset) { _, f in Text(f).font(.footnote) }
            }
        }
        if let e = model.error { Section { Text(e).foregroundStyle(.red) } }
        Section {
            Button {
                Task { await save() }
            } label: {
                Group { if model.busy { ProgressView() } else { Text("Import") } }.frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.busy || plan.writes.isEmpty)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())
        }
    }

    private func save() async {
        // Built again against the vault as it is now, in case a sync landed since.
        let fresh = Import.build(existing: model.items, parsed, newId: { UUID().uuidString.lowercased() })
        let n = fresh.count(.add) + fresh.count(.username)
        if await model.write(fresh.writes.map { .put(id: $0.id, item: $0.item) }) != nil { done(n) }
    }
}
