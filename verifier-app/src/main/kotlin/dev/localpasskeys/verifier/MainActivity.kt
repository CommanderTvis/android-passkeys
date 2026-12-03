package dev.localpasskeys.verifier

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.localpasskeys.webauthn.CredentialKind
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import java.time.LocalTime
import java.time.format.DateTimeFormatter

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val ceremonies = Ceremonies(this)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) { Screen(ceremonies) }
            }
        }
    }

    @Composable
    private fun Screen(ceremonies: Ceremonies) {
        var name by remember { mutableStateOf("") }
        val log = remember { mutableStateListOf<Pair<String, Boolean>>() }
        val scope = rememberCoroutineScope()
        val credentials by remember(name) { if (name.isBlank()) flowOf(emptyList()) else ceremonies.credentials(name.trim()) }.collectAsState(initial = emptyList())

        fun run(block: suspend () -> String) {
            scope.launch {
                val time = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"))
                try {
                    log.add(0, time + "  " + block() to true)
                } catch (e: Exception) {
                    log.add(0, time + "  " + (e.message ?: e.javaClass.simpleName) to false)
                }
            }
        }

        Column(Modifier.safeDrawingPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Passkey verifier", style = MaterialTheme.typography.headlineSmall)
            Text("Relying party " + BuildConfig.RP_ID + ". Verified in this app, stored on this phone; no server.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(name, { name = it }, label = { Text("Account") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { run { ceremonies.register(this@MainActivity, name.trim(), CLASSIC_ALGS, CredentialKind.CLASSIC) } }) { Text("Register classic") }
                Button(onClick = { run { ceremonies.register(this@MainActivity, name.trim(), PQ_ALGS, CredentialKind.POST_QUANTUM) } }) { Text("Register post-quantum") }
                OutlinedButton(onClick = { run { ceremonies.register(this@MainActivity, name.trim(), PQ_ALGS + CLASSIC_ALGS, null) } }) { Text("Post-quantum preferred") }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { run { ceremonies.signIn(this@MainActivity, name.trim(), null) } }) { Text("Sign in") }
                OutlinedButton(onClick = { run { ceremonies.signIn(this@MainActivity, name.trim(), CredentialKind.POST_QUANTUM) } }) { Text("Post-quantum step-up") }
            }
            Text("Credentials", style = MaterialTheme.typography.titleMedium)
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(credentials, key = { it.credentialId }) { c -> CredentialRow(c) { run { ceremonies.forget(c.credentialId); "forgot " + c.credentialId.take(12) + "…" } } }
                item { Text("Log", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 12.dp)) }
                items(log) { (line, ok) ->
                    Text(line, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = if (ok) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error)
                }
            }
        }
    }

    @Composable
    private fun CredentialRow(c: RegisteredEntity, onForget: () -> Unit) {
        val pq = c.kind == CredentialKind.POST_QUANTUM
        val tint = if (pq) Color(0x2E1B8A3A) else Color(0x263B6FD8)
        Row(
            Modifier.fillMaxWidth().background(tint, RoundedCornerShape(8.dp)).padding(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text((if (pq) "🛡 " else "🔑 ") + c.kind.label + " · " + c.alg.coseName + " · " + c.securityLevel.label, fontWeight = FontWeight.SemiBold)
                Text("id " + c.credentialId.take(12) + "…  sign count " + c.signCount, style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = onForget) { Text("Forget") }
        }
    }
}
