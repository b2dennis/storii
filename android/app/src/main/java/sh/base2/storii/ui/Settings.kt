package sh.base2.storii.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.NavController
import kotlinx.coroutines.launch
import sh.base2.storii.StoriiApp
import sh.base2.storii.data.Biometric
import sh.base2.storii.data.VaultStatus
import sh.base2.storii.vault

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(nav: NavController, activity: FragmentActivity) {
    val ctx = LocalContext.current
    val vault = ctx.vault
    val scope = rememberCoroutineScope()
    val status by vault.status.collectAsState()
    val s = status as? VaultStatus.Unlocked ?: return
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var autofillOn by remember { mutableStateOf(false) }
    var bioOn by remember { mutableStateOf(Biometric.enabled(ctx)) }
    var bioPassword by remember { mutableStateOf<String?>(null) }
    var bioError by remember { mutableStateOf<String?>(null) }
    var lockMinutes by remember { mutableIntStateOf(StoriiApp.lockMinutes(ctx)) }
    var lockMenu by remember { mutableStateOf(false) }
    var confirmLogout by remember { mutableStateOf(false) }
    var changing by remember { mutableStateOf(false) }

    // Re-check when coming back from the system settings.
    LaunchedEffect(Unit) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            autofillOn = ctx.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
        }
    }

    Scaffold(topBar = {
        TopAppBar(title = { Text("Settings") },
            navigationIcon = { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } })
    }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Text("Autofill", style = MaterialTheme.typography.titleMedium)
            Text(if (autofillOn) "storii fills logins and 2FA codes in apps and browsers."
                else "Make storii your autofill service to fill logins and 2FA codes in apps and browsers. In Chrome, also choose " +
                    "Settings › Autofill services › Autofill using another service.", style = MaterialTheme.typography.bodyMedium)
            if (!autofillOn) Button(onClick = {
                ctx.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:${ctx.packageName}")))
            }) { Text("Use storii for autofill") }
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                Text("Passkeys", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 8.dp))
                Text("Apps and browsers can save passkeys in storii and sign in with them. Turn storii on under " +
                    "Passwords, passkeys & accounts.", style = MaterialTheme.typography.bodyMedium)
                OutlinedButton(onClick = {
                    runCatching { androidx.credentials.CredentialManager.create(ctx).createSettingsPendingIntent().send() }
                        .onFailure { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_SETTINGS)) }
                }) { Text("Passkey settings") }
            }
            HorizontalDivider()

            Text("Unlocking", style = MaterialTheme.typography.titleMedium)
            if (Biometric.available(ctx)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Biometric unlock")
                        Text("Fingerprint or face instead of the master password", style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(bioOn, { on ->
                        if (on) bioPassword = "" else { Biometric.forget(ctx); bioOn = false }
                    })
                }
                bioError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
            Row(Modifier.fillMaxWidth().clickable { lockMenu = true }, verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Lock after")
                    Text(if (lockMinutes == 0) "Never (until the app is killed)" else "$lockMinutes minutes in the background",
                        style = MaterialTheme.typography.bodySmall)
                }
                DropdownMenu(lockMenu, { lockMenu = false }) {
                    listOf(1, 5, 15, 60, 0).forEach { m ->
                        DropdownMenuItem(text = { Text(if (m == 0) "Never" else "$m minutes") }, onClick = {
                            StoriiApp.setLockMinutes(ctx, m)
                            lockMinutes = m
                            lockMenu = false
                        })
                    }
                }
            }
            HorizontalDivider()

            Text("Password health", style = MaterialTheme.typography.titleMedium)
            Text("Find reused and weak passwords, and check which ones turned up in data breaches.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onClick = { nav.navigate(HealthRoute) }) { Text("Check passwords") }
            HorizontalDivider()

            Text("Recently deleted", style = MaterialTheme.typography.titleMedium)
            Text("Deleted secrets and contexts stay in the trash for 30 days.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onClick = { nav.navigate(TrashRoute) }) { Text("Open the trash") }
            HorizontalDivider()

            Text("Sharing", style = MaterialTheme.typography.titleMedium)
            Text("Share some secrets with family or a team. Everyone in a share sees and changes them.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onClick = { nav.navigate(SharingRoute) }) { Text("Shares") }
            HorizontalDivider()

            Text("Backups", style = MaterialTheme.typography.titleMedium)
            Text("Save all your secrets to an encrypted file, or restore one.", style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onClick = { nav.navigate(BackupsRoute) }) { Text("Backups") }
            HorizontalDivider()

            Text("Import", style = MaterialTheme.typography.titleMedium)
            Text("Bring your logins over from Google Password Manager, Chrome, Firefox, Bitwarden or 1Password, and your 2FA codes from Authy.",
                style = MaterialTheme.typography.bodyMedium)
            OutlinedButton(onClick = { nav.navigate(ImportRoute()) }) { Text("Import passwords") }
            HorizontalDivider()

            Text("Account", style = MaterialTheme.typography.titleMedium)
            Text("${s.username} on ${s.server}")
            OutlinedButton(onClick = { changing = true }) { Text("Change master password") }
            OutlinedButton(onClick = { confirmLogout = true }) { Text("Log out of this device", color = MaterialTheme.colorScheme.error) }
        }
    }

    // Turning biometrics on asks for the master password once, so a picked-up unlocked phone can't enable it silently.
    bioPassword?.let { pw ->
        var value by remember { mutableStateOf(pw) }
        AlertDialog(onDismissRequest = { bioPassword = null }, title = { Text("Master password") },
            text = { PasswordField(value, { value = it }, "Master password") },
            confirmButton = {
                TextButton(onClick = {
                    scope.launch {
                        try {
                            val key = vault.unlock(value)
                            bioPassword = null
                            Biometric.enable(activity, key)
                            bioOn = true
                            bioError = null
                        } catch (e: Exception) {
                            bioPassword = null
                            bioError = e.message
                        }
                    }
                }) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { bioPassword = null }) { Text("Cancel") } })
    }
    if (changing) {
        var current by remember { mutableStateOf("") }
        var pw by remember { mutableStateOf("") }
        var pw2 by remember { mutableStateOf("") }
        var err by remember { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        AlertDialog(onDismissRequest = { if (!busy) changing = false }, title = { Text("Change master password") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    PasswordField(current, { current = it; err = "" }, "Current master password")
                    PasswordField(pw, { pw = it; err = "" }, "New master password")
                    PasswordField(pw2, { pw2 = it; err = "" }, "Repeat it")
                    Text("Your secrets stay as they are. Other devices are logged out and need the new password. " +
                        "There is no way to recover it if you forget it.", style = MaterialTheme.typography.bodySmall)
                    if (err.isNotEmpty()) Text(err, color = MaterialTheme.colorScheme.error)
                }
            },
            confirmButton = {
                TextButton(enabled = !busy, onClick = {
                    err = when {
                        weakPassword(pw) -> "Use at least 12 characters and three of: lowercase, uppercase, digits, symbols."
                        pw != pw2 -> "The new passwords don't match."
                        pw == current -> "That's the current password."
                        else -> ""
                    }
                    if (err.isNotEmpty()) return@TextButton
                    busy = true
                    scope.launch {
                        try {
                            vault.changePassword(current, pw)
                            changing = false
                            Toast.makeText(ctx, "Master password changed", Toast.LENGTH_SHORT).show()
                        } catch (e: Exception) {
                            err = e.message ?: "Didn't work"
                        } finally {
                            busy = false
                        }
                    }
                }) { Text(if (busy) "Deriving keys…" else "Change") }
            },
            dismissButton = { TextButton(enabled = !busy, onClick = { changing = false }) { Text("Cancel") } })
    }
    if (confirmLogout) AlertDialog(onDismissRequest = { confirmLogout = false },
        title = { Text("Log out?") }, text = { Text("The local copy of the vault is removed from this device. Your secrets stay on the server.") },
        confirmButton = { TextButton(onClick = { scope.launch { vault.logout() } }) { Text("Log out") } },
        dismissButton = { TextButton(onClick = { confirmLogout = false }) { Text("Cancel") } })
}
