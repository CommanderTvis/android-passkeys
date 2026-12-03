package dev.localpasskeys.provider

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import dev.localpasskeys.webauthn.CredentialKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dao = CredentialDatabase.get(this).credentials()
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    var hardware by remember { mutableStateOf<HardwareStatus?>(null) }
                    LaunchedEffect(Unit) { hardware = withContext(Dispatchers.IO) { Hardware.status(this@MainActivity) } }
                    val credentials by dao.all().collectAsState(initial = emptyList())
                    val scope = rememberCoroutineScope()
                    Column(Modifier.safeDrawingPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Local passkeys", style = MaterialTheme.typography.headlineSmall)
                        HardwareCard(hardware)
                        Button(onClick = { openProviderSettings() }) {
                            Text("Choose passkey provider in Settings")
                        }
                        Text("Passkeys on this device", style = MaterialTheme.typography.titleMedium)
                        if (credentials.isEmpty()) Text("None yet.", style = MaterialTheme.typography.bodyMedium)
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            items(credentials, key = { it.credentialId }) { c ->
                                CredentialRow(c) { scope.launch(Dispatchers.IO) { dao.forget(c) } }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun ComponentActivity.openProviderSettings() {
    try {
        CredentialManager.create(this).createSettingsPendingIntent().send()
    } catch (e: android.app.PendingIntent.CanceledException) {
        android.util.Log.w(PasskeyProviderService.TAG, "settings intent cancelled", e)
    }
}

@Composable
private fun HardwareCard(h: HardwareStatus?) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (h == null) {
                Text("Measuring Keystore…")
                return@Column
            }
            if (!h.enabled) {
                Text("Disabled: this phone has no hardware-backed Keystore.", fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.error)
                return@Column
            }
            Text("StrongBox: " + if (h.hasStrongBox) "present" else "absent")
            Text("Classic keys: " + h.classicLevel.label)
            Text("Post-quantum keys: " + (h.mlDsaLevel?.label ?: "unavailable; classic fallback"))
        }
    }
}

@Composable
private fun CredentialRow(c: CredentialEntity, onForget: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Image(
                painterResource(if (c.kind == CredentialKind.POST_QUANTUM) R.drawable.ic_shield else R.drawable.ic_key),
                contentDescription = c.kind.label,
                modifier = Modifier.size(32.dp),
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(label(c.alg, c.securityLevel), fontWeight = FontWeight.SemiBold)
                Text(c.userName + " @ " + c.rpId, style = MaterialTheme.typography.bodySmall)
                Text("sign count " + c.signCount, style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = onForget) { Text("Delete") }
        }
    }
}
