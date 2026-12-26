package io.github.pstanar.pstotp

import android.app.Application
import androidx.test.platform.app.InstrumentationRegistry
import io.github.pstanar.pstotp.core.crypto.SecureStore
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.session.VaultSession

/** Helpers for tests that drive the view models. These use the app's own database, tokens and [VaultSession]. */
internal object ViewModelTests {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    val app = instrumentation.targetContext.applicationContext as Application

    /** Call before and after each test. */
    fun clean() {
        VaultSession.shared.lock()
        AppDatabase.getInstance(app).clearAllTables()
        SecureStore.clear(app)
    }

    fun onMain(block: () -> Unit) = instrumentation.runOnMainSync(block)

    /** @param error what the app shows, for the message if [condition] never comes true. */
    fun until(what: String, error: () -> String?, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 60_000
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "timed out waiting until $what; error: ${error()}" }
            Thread.sleep(20)
        }
    }
}
