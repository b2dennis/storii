#if os(iOS)
import AuthenticationServices
import StoriiCore
import SwiftUI

/// Import from another app (iOS 26 credential exchange): in the other password manager the user picks Export and then
/// storii; iOS opens storii with an ASCredentialExchangeActivity holding a short-lived token, and
/// ASCredentialImportManager hands over what was exported. That's encoded as CXF JSON (Apple's Codable encoding is
/// the CXF format) and read by StoriiCore's CxfImport, the same as on Android. The AutoFill extension declares
/// SupportsCredentialExchange in its Info.plist (project.yml), which is what lists storii as a destination.
enum CredentialExchange {
    /// ASCredentialExchangeActivity, which needs iOS 26 to name.
    static var activityType: String {
        if #available(iOS 26.0, *) { ASCredentialExchangeActivity } else { "ASCredentialExchangeActivity" }
    }

    static func token(_ activity: NSUserActivity) -> UUID? {
        guard #available(iOS 26.0, *) else { return nil }
        return activity.userInfo?[ASCredentialImportToken] as? UUID
    }

    /// What the other app exported, as CXF JSON.
    static func receive(_ token: UUID) async throws -> Data {
        guard #available(iOS 26.0, *) else { throw StoriiError("Importing from another app needs iOS 26.") }
        let exported = try await ASCredentialImportManager().importCredentials(token: token)
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .secondsSince1970
        return try enc.encode(exported)
    }
}

/// The token waits here until the vault is unlocked; then CredentialImportView takes it.
@MainActor @Observable
final class PendingImport {
    var token: UUID?
}

/// What arrived from the other app, what storii will do with it, and the button that does it.
struct CredentialImportView: View {
    let token: UUID
    let done: () -> Void
    @Environment(AppModel.self) private var model
    @State private var plan: Import.Plan?
    @State private var parsed: Import.Parsed?
    @State private var failure: String?
    @State private var imported: Int?

    var body: some View {
        NavigationStack {
            Form {
                if let n = imported {
                    Section {
                        Label("Imported \(n == 1 ? "1 item" : "\(n) items").", systemImage: "checkmark.circle.fill")
                    }
                } else if let failure {
                    Section { Text(failure).foregroundStyle(.red) }
                } else if let plan, let parsed {
                    ImportSummary(plan: plan, parsed: parsed, source: "the other app") { imported = $0 }
                } else {
                    Section { HStack(spacing: 12) { ProgressView(); Text("Receiving from the other app…").foregroundStyle(.secondary) } }
                }
            }
            .navigationTitle("Import")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: imported == nil ? .cancellationAction : .confirmationAction) {
                    Button(imported == nil ? "Cancel" : "Done", action: done).disabled(model.busy)
                }
            }
        }
        .interactiveDismissDisabled(model.busy)
        .task { await receive() }
    }

    private func receive() async {
        do {
            let data = try await CredentialExchange.receive(token)
            let p = try CxfImport.parse(data)
            parsed = p
            plan = Import.build(existing: model.items, p, newId: { UUID().uuidString.lowercased() })
        } catch {
            failure = "storii couldn't receive the items from the other app. Export them again. (\(error.localizedDescription))"
        }
    }
}
#endif
