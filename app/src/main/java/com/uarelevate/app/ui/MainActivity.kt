package com.uarelevate.app.ui

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.input.TextFieldValue
import com.uarelevate.app.RootManager
import com.uarelevate.app.Scheme
import com.uarelevate.app.boot.BootImageLoader
import com.uarelevate.app.boot.UarParams
import com.uarelevate.app.elevate.ActiveChannel
import com.uarelevate.app.elevate.SchemeRunner
import com.uarelevate.app.payload.Payload
import com.uarelevate.app.util.StartupCleanup
import com.uarelevate.app.priv.ChannelKind
import com.uarelevate.app.priv.Channels
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    ElevateScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ElevateScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var scheme by remember { mutableStateOf(Scheme.DEFAULT) }
    var channelKind by remember { mutableStateOf(ChannelKind.AUTO) }
    var channelState by remember { mutableStateOf(Channels.state(ChannelKind.AUTO)) }
    var manager by remember { mutableStateOf(RootManager.DEFAULT) }
    var bootLabel by remember { mutableStateOf<String?>(null) }
    var bootFile by remember { mutableStateOf<File?>(null) }
    var built by remember { mutableStateOf<UarParams.Built?>(null) }
    var busy by remember { mutableStateOf(false) }
    var overrides by remember { mutableStateOf(TextFieldValue("")) }
    var log by remember { mutableStateOf<List<String>>(emptyList()) }

    fun addLog(line: String) {
        log = log + line
    }

    // every start begins from a clean log: in-app, local cache, device side
    LaunchedEffect(Unit) {
        busy = true
        val removed = StartupCleanup.once(context, channelKind) { addLog(it) }
        if (removed >= 0) addLog("[*] 启动清理完成，共清除 $removed 项")
        channelState = Channels.state(channelKind)
        busy = false
    }

    val bootPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        addLog("[*] boot image selected: $uri")
        scope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    val cache = File(context.cacheDir, "boot.img")
                    context.contentResolver.openInputStream(uri)?.use { input ->
                        cache.outputStream().use { output -> input.copyTo(output) }
                    } ?: error("cannot open the selected boot image")
                    val image = BootImageLoader.load(cache) { addLog(it) }
                    val params = UarParams.build(image.kernel, image.release) { addLog(it) }
                    bootFile = cache
                    params
                }
            }
            outcome.onSuccess {
                built = it
                bootLabel = it.release ?: "unknown kernel"
            }.onFailure {
                addLog("[!] boot parse failed: ${it.message}")
            }
            busy = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("UAR Elevate", style = MaterialTheme.typography.headlineSmall)
        Text(
            "CVE-2026-143204 · Shizuku / Stellar 授权 · 手动选择 boot 与 root 管理器",
            style = MaterialTheme.typography.bodySmall,
        )

        // 0. escalation scheme
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("1. 提权方案（手动选择）", style = MaterialTheme.typography.titleMedium)
                Scheme.entries.forEach { candidate ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        RadioButton(
                            selected = scheme == candidate,
                            onClick = { scheme = candidate },
                        )
                        Column {
                            Text(candidate.label, style = MaterialTheme.typography.bodyMedium)
                            Text(candidate.detail, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        // 1. privileged channel
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("2. 授权通道", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ChannelKind.entries.forEach { kind ->
                        FilterChip(
                            selected = channelKind == kind,
                            onClick = {
                                channelKind = kind
                                channelState = Channels.state(kind)
                            },
                            label = { Text(kind.label) },
                        )
                    }
                }
                Text(
                    if (channelState.granted) "已授权 · uid=${channelState.uid}"
                    else "未授权 · ${channelState.detail}",
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { channelState = Channels.state(channelKind) }) {
                        Text("刷新")
                    }
                    OutlinedButton(onClick = {
                        val channel = Channels.active(channelKind)
                        if (channel == null) addLog("[!] 没有可用的通道服务")
                        else if (!channel.requestPermission(1)) addLog("[!] 无法发起授权请求")
                        channelState = Channels.state(channelKind)
                    }) {
                        Text("请求授权")
                    }
                }
            }
        }

        // 2. boot image
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("3. boot 镜像（手动选择）", style = MaterialTheme.typography.titleMedium)
                Text(
                    bootLabel?.let { "内核：$it" } ?: "尚未选择 boot 镜像，参数表为空",
                    style = MaterialTheme.typography.bodySmall,
                )
                Button(
                    enabled = !busy,
                    onClick = { bootPicker.launch(arrayOf("*/*")) },
                ) {
                    Text("选择 boot.img")
                }
                built?.let { params ->
                    Text(
                        "已解析 ${params.filled} 项，未解析 ${params.missing.size} 项",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    params.missing.forEach { item ->
                        Text("· $item", style = MaterialTheme.typography.bodySmall)
                    }
                }
                OutlinedTextField(
                    value = overrides,
                    onValueChange = { overrides = it },
                    label = { Text("手工补充参数（每行 KEY=0x…）") },
                    placeholder = {
                        Text("UAR_OFF_SKB_DESTRUCTOR=0x108\nUAR_FAKE_OBJECT_OFFSET=0x40")
                    },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    enabled = built != null,
                    onClick = {
                        val base = built ?: return@OutlinedButton
                        val merged = UarParams.override(base, overrides.text)
                        built = merged
                        addLog("[*] 手工参数已合并：${merged.filled} 项，仍缺 ${merged.missing.size} 项")
                    },
                ) {
                    Text("应用手工参数")
                }
            }
        }

        // 3. root manager
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("4. root 管理器（手动选择）", style = MaterialTheme.typography.titleMedium)
                RootManager.entries.forEach { candidate ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        RadioButton(
                            selected = manager == candidate,
                            onClick = { manager = candidate },
                        )
                        Column {
                            Text(candidate.label, style = MaterialTheme.typography.bodyMedium)
                            Text(candidate.description, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        // 4. run
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("5. 执行", style = MaterialTheme.typography.titleMedium)
                Button(
                    enabled = !busy && if (scheme == Scheme.UAR_143204) built != null else bootFile != null,
                    onClick = {
                        val image = bootFile
                        // manual KEY=0x.. overrides are merged in, exactly as the
                        // "应用手工参数" button does for the preview
                        val params = built?.let { UarParams.override(it, overrides.text) }
                        busy = true
                        ActiveChannel.kind = channelKind
                        addLog("[*] 方案 ${scheme.label} · 管理器 ${manager.label}")
                        scope.launch {
                            runCatching {
                                if (scheme == Scheme.UAR_143204) {
                                    val built = params ?: error("先解析 boot 镜像")
                                    Payload.run(
                                        kind = channelKind,
                                        manager = manager,
                                        kmi = Payload.kmiFor(built.release),
                                        conf = built.conf,
                                        onLog = { addLog(it) },
                                    )
                                } else {
                                    val file = image ?: error("先选择 boot 镜像")
                                    SchemeRunner.run(context, scheme, manager, file) { addLog(it) }
                                }
                            }.onSuccess { addLog("[*] 结束，返回码 $it") }
                                .onFailure { addLog("[!] ${it.message}") }
                            channelState = Channels.state(channelKind)
                            busy = false
                        }
                    }
                ) {
                    Text(if (busy) "运行中…" else "开始")
                }
                Text(
                    "提权会破坏内核状态，失败可能导致重启或无法开机。只在你自己能恢复的设备上运行。",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        // 5. log
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("日志", style = MaterialTheme.typography.titleMedium)
                    OutlinedButton(onClick = {
                        scope.launch {
                            log = emptyList()
                            val count = StartupCleanup.run(context, channelKind) { addLog(it) }
                            addLog("[*] 手动清理完成，共清除 $count 项")
                        }
                    }) {
                        Text("清空并重扫")
                    }
                }
                log.takeLast(120).forEach { line ->
                    Text(
                        line,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }
    }
}
