package io.github.pstanar.pstotp

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import io.github.pstanar.pstotp.ViewModelTests.app
import io.github.pstanar.pstotp.ViewModelTests.clean
import io.github.pstanar.pstotp.ViewModelTests.onMain
import io.github.pstanar.pstotp.ViewModelTests.until
import io.github.pstanar.pstotp.core.db.AppDatabase
import io.github.pstanar.pstotp.core.db.SettingsEntity
import io.github.pstanar.pstotp.core.db.SettingsKeys
import io.github.pstanar.pstotp.core.session.VaultSession
import io.github.pstanar.pstotp.ui.VaultViewModel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * When the vault locks by itself, with the real screen: after the timeout in the background, but not by turning the phone.
 *
 * Run on an emulator only: it uses the app's own database, and Gradle uninstalls the app afterwards.
 */
class AutoLockTest {

    private val session = VaultSession.shared
    private var open: ActivityScenario<MainActivity>? = null

    @Before
    fun setUp() = clean()

    @After
    fun tearDown() {
        open?.close()
        clean()
    }

    @Test
    fun turningThePhoneKeepsTheVaultOpen() {
        val screen = launch(lockTimeoutMs = 0)
        val vault = setUpVault(screen)

        screen.recreate()

        assertSame(vault, vaultOf(screen))
        assertTrue(session.isUnlocked.value)
    }

    @Test
    fun comingBackAfterTheTimeoutLocks() {
        setUpVault(launch(lockTimeoutMs = 0))

        toTheBackground()
        assertTrue(session.isUnlocked.value)
        toTheForeground()

        assertFalse(session.isUnlocked.value)
    }

    @Test
    fun comingBackBeforeTheTimeoutDoesNotLock() {
        setUpVault(launch(lockTimeoutMs = Long.MAX_VALUE))

        toTheBackground()
        toTheForeground()

        assertTrue(session.isUnlocked.value)
    }

    /** The new screen must know since when the app was in the background. */
    @Test
    fun comingBackLocksAlsoIfThePhoneWasTurnedInTheBackground() {
        val screen = launch(lockTimeoutMs = 0)
        setUpVault(screen)

        toTheBackground()
        screen.recreate()
        toTheForeground()

        assertFalse(session.isUnlocked.value)
    }

    /** The app's process often outlives its screen, and the next screen may have another timeout. */
    @Test
    fun aClosedScreensTimeoutNoLongerCounts() {
        val first = launch(lockTimeoutMs = 0)
        first.recreate()
        first.close()
        setUpVault(launch(lockTimeoutMs = Long.MAX_VALUE))

        toTheBackground()
        toTheForeground()

        assertTrue(session.isUnlocked.value)
    }

    private fun launch(lockTimeoutMs: Long): ActivityScenario<MainActivity> {
        runBlocking {
            AppDatabase.getInstance(app).settingsDao()
                .set(SettingsEntity(SettingsKeys.LOCK_TIMEOUT_MS, lockTimeoutMs.toString()))
        }
        val screen = ActivityScenario.launch(MainActivity::class.java)
        open = screen
        val vault = vaultOf(screen)
        until("the settings are read", { vault.error.value }) { vault.lockTimeoutMs.value == lockTimeoutMs }
        return screen
    }

    private fun setUpVault(screen: ActivityScenario<MainActivity>): VaultViewModel {
        val vault = vaultOf(screen)
        onMain { vault.setupPassword("Local-Passw0rd") {} }
        until("the vault is set up", { vault.error.value }) { vault.isUnlocked.value }
        return vault
    }

    private fun vaultOf(screen: ActivityScenario<MainActivity>): VaultViewModel {
        lateinit var vault: VaultViewModel
        screen.onActivity { vault = ViewModelProvider(it)[VaultViewModel::class.java] }
        return vault
    }

    // Reported to the app's observers directly: the system does it with a delay, and not at all for a turned phone.
    private fun toTheBackground() {
        report(Lifecycle.Event.ON_STOP)
        Thread.sleep(20)
    }

    private fun toTheForeground() = report(Lifecycle.Event.ON_RESUME)

    private fun report(event: Lifecycle.Event) =
        onMain { (ProcessLifecycleOwner.get().lifecycle as LifecycleRegistry).handleLifecycleEvent(event) }
}
