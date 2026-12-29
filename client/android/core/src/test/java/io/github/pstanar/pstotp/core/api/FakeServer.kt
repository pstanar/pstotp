package io.github.pstanar.pstotp.core.api

import java.net.ServerSocket
import kotlin.concurrent.thread

/** Answers one request with [status] and [body]. */
internal fun clientOfServerAnswering(status: Int, body: String, contentType: String = "application/json"): ApiClient {
    val server = ServerSocket(0)
    thread {
        server.use {
            it.accept().use { socket ->
                val reader = socket.getInputStream().bufferedReader()
                while (!reader.readLine().isNullOrEmpty()) { /* headers */ }
                socket.getOutputStream().write(
                    ("HTTP/1.1 $status X\r\nContent-Type: $contentType\r\n" +
                        "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray(),
                )
            }
        }
    }
    return ApiClient("http://127.0.0.1:${server.localPort}").apply { setTokens("access", "refresh") }
}
