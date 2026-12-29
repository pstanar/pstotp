package io.github.pstanar.pstotp.core.api

import java.net.ServerSocket
import kotlin.concurrent.thread

/** Answers one request with [status] and [body]. [onRequest] gets the request's body first. */
internal fun clientOfServerAnswering(
    status: Int,
    body: String,
    contentType: String = "application/json",
    onRequest: (String) -> Unit = {},
): ApiClient {
    val server = ServerSocket(0)
    thread {
        server.use {
            it.accept().use { socket ->
                val reader = socket.getInputStream().bufferedReader()
                var length = 0
                while (true) {
                    val header = reader.readLine()
                    if (header.isNullOrEmpty()) break
                    if (header.startsWith("Content-Length:", ignoreCase = true)) length = header.substringAfter(':').trim().toInt()
                }
                onRequest(String(CharArray(length) { reader.read().toChar() }))
                socket.getOutputStream().write(
                    ("HTTP/1.1 $status X\r\nContent-Type: $contentType\r\n" +
                        "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray(),
                )
            }
        }
    }
    return ApiClient("http://127.0.0.1:${server.localPort}").apply { setTokens("access", "refresh") }
}
