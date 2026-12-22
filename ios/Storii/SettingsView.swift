import AuthenticationServices
import StoriiCore
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var autofillOn = false
    @State private var biometrics = Biometrics.enabled
    @State private var askPassword = false
    @State private var password = ""
    @State private var lockMinutes = AppModel.lockMinutes
    @State private var confirmLogout = false
    @State private var message: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("AutoFill", value: autofillOn ? "On" : "Off")
                    if !autofillOn {
                        Button("Turn on storii AutoFill") {
                            Task {
                                _ = await ASSettingsHelper.requestToTurnOnCredentialProviderExtension()
                                await checkAutofill()
                            }
                        }
                    }
                } header: { Text("AutoFill") } footer: {
                    Text("storii fills passwords and 2FA codes in Safari and apps, for the websites in each secret's contexts. "
                        + "You can also turn it on in \(Platform.autofillSettingsPath).")
                }
                Section {
                    if Biometrics.available {
                        Toggle("Unlock with \(Biometrics.name)", isOn: Binding(get: { biometrics }, set: { on in
                            if on { askPassword = true } else { Biometrics.forget(); biometrics = false }
                        }))
                    }
                    Picker("Lock after", selection: $lockMinutes) {
                        Text("1 minute").tag(1)
                        Text("5 minutes").tag(5)
                        Text("15 minutes").tag(15)
                        Text("1 hour").tag(60)
                        Text("Never").tag(0)
                    }
                    .onChange(of: lockMinutes) { _, m in AppModel.lockMinutes = m }
                    Button("Lock now") { model.lock() }
                } header: { Text("Unlocking") } footer: { Text("How long storii may stay unlocked in the background.") }
                Section {
                    NavigationLink("Check passwords") { HealthView() }
                } header: { Text("Password health") } footer: {
                    Text("Find reused and weak passwords, and check which ones turned up in data breaches.")
                }
                Section {
                    NavigationLink("Shares") { SharingView() }
                } header: { Text("Sharing") } footer: {
                    Text("Share secrets with family or a team. Everyone in a share sees and edits its secrets; the server can't read them.")
                }
                Section {
                    NavigationLink("Recently deleted") { TrashView() }
                } footer: { Text("Deleted secrets and contexts stay in the trash for 30 days.") }
                Section {
                    NavigationLink("Backups") { BackupsView() }
                } footer: { Text("Save all your secrets to an encrypted file, or restore one.") }
                Section {
                    NavigationLink("Import") { ImportView() }
                } footer: { Text("Bring in passwords from Bitwarden, 1Password or a browser's export file.") }
                Section("Account") {
                    LabeledContent("User", value: model.username)
                    LabeledContent("Server", value: model.server)
                    Button("Sync now") { Task { await model.sync(); message = model.error ?? "Up to date." } }
                    NavigationLink("Change master password") { MasterPasswordView() }
                    Button("Log out of this device", role: .destructive) { confirmLogout = true }
                }
                if let m = message { Text(m).foregroundStyle(.secondary) }
            }
            .formStyle(.grouped)
            .navigationTitle("Settings")
            .task { await checkAutofill() }
            .alert("Master password", isPresented: $askPassword) {
                SecureField("Master password", text: $password)
                Button("Continue") { enableBiometrics() }
                Button("Cancel", role: .cancel) { password = "" }
            } message: { Text("Confirm it once to turn on \(Biometrics.name).") }
            .confirmationDialog("Log out?", isPresented: $confirmLogout, titleVisibility: .visible) {
                Button("Log out", role: .destructive) { Task { await model.logout() } }
            } message: { Text("The local copy of the vault is removed from this device. Your secrets stay on the server.") }
        }
    }

    private func checkAutofill() async {
        autofillOn = await ASCredentialIdentityStore.shared.state().isEnabled
        if autofillOn { await Identities.update(model.vault) }
    }

    /// Asking for the master password here means a picked-up unlocked phone can't turn biometrics on silently.
    private func enableBiometrics() {
        let pw = password
        password = ""
        Task {
            guard await model.unlock(password: pw), let key = model.vault.key else {
                message = model.error
                return
            }
            do {
                try Biometrics.save(key: key, account: model.username, server: model.server)
                biometrics = true
            } catch {
                message = error.localizedDescription
            }
        }
    }
}

/// A new master password. The vault key stays, so secrets aren't re-encrypted and Face ID keeps working; other devices
/// are signed out.
struct MasterPasswordView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var current = ""
    @State private var fresh = ""
    @State private var repeated = ""
    @State private var error: String?
    @State private var busy = false

    var body: some View {
        Form {
            Section {
                SecureField("Current master password", text: $current)
            }
            Section {
                SecureField("New master password", text: $fresh)
                SecureField("Repeat it", text: $repeated)
            } footer: {
                Text("Your secrets stay as they are. Other devices are logged out and need the new password. "
                    + "There is no way to recover it if you forget it.")
            }
            if let error { Text(error).foregroundStyle(.red) }
            Button(busy ? "Deriving keys…" : "Change master password") { Task { await change() } }
                .disabled(busy || current.isEmpty || fresh.isEmpty)
        }
        .formStyle(.grouped)
        .navigationTitle("Master password")
    }

    private func change() async {
        if let e = SetupView.checkMasterPassword(fresh) { return error = e }
        if fresh != repeated { return error = "The new passwords don't match." }
        if fresh == current { return error = "That's the current password." }
        busy = true
        defer { busy = false }
        let (c, n) = (current, fresh)
        if await model.run({ try await model.vault.changePassword(current: c, to: n) }) {
            dismiss()
        } else {
            error = model.error
        }
    }
}
